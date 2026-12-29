"""Every source and every Ardoq workspace, described once (ADR 0040).

Adding a source starts here: one ``Source`` line and, when it has a workspace of
its own, one ``Workspace`` line. The lists the rest of the package needs are
derived from these two tables, so they cannot disagree:

- the API's source catalogue (``ardoq_sync.api.service.source_catalog``);
- the workspace settings and which sources push to each
  (``ardoq_sync.setting_parsers``);
- the workspace roles the Ardoq blueprint checks
  (``ardoq_sync.architecture.ardoq_blueprint``);
- the canonical model's table names (``ardoq_sync.canonical.layout``);
- every group of sources that share a trait, such as the public clouds or the
  sources a manifest binds a running resource to (``sources_with``; ADR 0066).

What stays written by hand, because it is a decision and not a list, is named in
``docs/adding_a_source.md``; ``tests/test_source_descriptors.py`` fails with the
missing place when a source is described here and not there.

Only the standard library is imported, so the engine, the canonical job and the
API can all read this module.
"""

import re
from dataclasses import dataclass
from typing import Dict, FrozenSet, Mapping, Optional, Tuple

SYNC_MODE_MODEL_TREE = "model_tree"
SYNC_MODE_NATIVE_DELTA = "native_delta"
SYNC_MODES: FrozenSet[str] = frozenset({SYNC_MODE_MODEL_TREE, SYNC_MODE_NATIVE_DELTA})

DEFAULT_ROLE = "default"
# Threat intelligence is not a source of its own: it is added to the trees of the
# workspaces marked ``threat_intel`` and takes their types and links with it.
THREAT_INTEL_SOURCE = "ThreatIntel"
# The sources other modules name one at a time.
SERVICENOW_SOURCE = "ServiceNow"
ARCHITECTURE_SOURCE = "ArchitectureAsCode"
KUBERNETES_SOURCE = "Kubernetes"
ANSIBLE_SOURCE = "Ansible"

# What a source is, said once and read by every module that treats such sources
# alike. A trait is a fact about the source, never the name of a feature.
# A public cloud: its resources lie in regions below its accounts, and its
# inventory holds their network, messaging services and security findings.
TRAIT_CLOUD = "cloud"
# It discovers running resources, and a manifest binds a container to one of
# them by the source's ``provider``.
TRAIT_RUNTIME = "runtime"
# A configuration item of the CMDB names one of its resources, so what it reads
# is added to the CMDB's record of that resource (ADR 0045).
TRAIT_CMDB_NAMED = "cmdb_named"
# It discovers a running machine or manages one's configuration, so a hardware
# asset in use is expected to be seen by it.
TRAIT_MACHINE_DISCOVERY = "machine_discovery"
# Its records are drawings of the estate, not part of it.
TRAIT_DRAWING = "drawing"
# Its records are work on the estate, not part of it.
TRAIT_WORK = "work"
# Its records say something of an application and are not part of the estate: a
# score, a rule failed. None is matched, and none is related to anything (ADR 0090).
TRAIT_STATEMENT = "statement"
TRAITS: Tuple[str, ...] = (
    TRAIT_CLOUD,
    TRAIT_RUNTIME,
    TRAIT_CMDB_NAMED,
    TRAIT_MACHINE_DISCOVERY,
    TRAIT_DRAWING,
    TRAIT_WORK,
    TRAIT_STATEMENT,
)
# The traits that are read with a provider token.
_PROVIDER_TRAITS: FrozenSet[str] = frozenset(
    {TRAIT_RUNTIME, TRAIT_CMDB_NAMED, TRAIT_MACHINE_DISCOVERY}
)
# A source that is not part of the estate has no other trait.
_APART_TRAITS: FrozenSet[str] = frozenset({TRAIT_DRAWING, TRAIT_WORK, TRAIT_STATEMENT})
# The trait every source of a kind has, and only a source of that kind.
_KIND_TRAITS: Mapping[str, str] = {
    "cloud": TRAIT_RUNTIME,
    "diagramming": TRAIT_DRAWING,
    "work_management": TRAIT_WORK,
    "architecture_scoring": TRAIT_STATEMENT,
}

# When a source's tree is pushed, relative to the others. The tree stage pushes
# the stages in this order, and the sources of one stage in the order the run
# was given them. Each stage is where it is for what its trees read of the
# trees before them:
STAGE_CMDB = "cmdb"
STAGE_ESTATE = "estate"
STAGE_AFTER_ESTATE = "after_estate"
STAGE_DESIGNS = "designs"
STAGE_CODE = "code"
STAGE_ARCHITECTURE = "architecture"
STAGE_PRODUCTS = "products"
STAGE_SCORECARDS = "scorecards"
PUSH_STAGES: Tuple[str, ...] = (
    # ServiceNow goes first: a discovered AI resource is called a shadow
    # candidate only against the AI records the CMDB holds this run (ADR 0031).
    STAGE_CMDB,
    # Every source that names no other stage: the providers' inventories and
    # whatever reads nothing of another tree.
    STAGE_ESTATE,
    # After the providers: a Kubernetes cluster says which of their resources
    # it runs on (ADR 0052), an AWS IAM role which of the AWS tree's resources
    # run as it (ADR 0054), a Google Cloud service account which of the Google
    # Cloud tree's resources run as it (ADR 0055), and an Oracle Cloud dynamic
    # group which of the OCI tree's resources it admits (ADR 0056).
    STAGE_AFTER_ESTATE,
    # With the design workspace on, the designs go after every source that
    # says what runs (ADR 0065). With it off, a source of this stage is pushed
    # with the estate.
    STAGE_DESIGNS,
    # HCP Terraform goes after the providers: each resource it manages says
    # whether their inventories hold it (ADR 0042).
    STAGE_CODE,
    # The architecture tree goes after them: its runtime-bound nodes are
    # hydrated from the cloud and VMware trees pushed before it.
    STAGE_ARCHITECTURE,
    # The product reference goes after them all: it is built from every tree
    # pushed before it (ADR 0037).
    STAGE_PRODUCTS,
    # The scorecards go last of all: they are read from every tree as it was
    # pushed (ADR 0050).
    STAGE_SCORECARDS,
)

_SOURCE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_ROLE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SETTING = re.compile(r"^(?:[A-Z][A-Z0-9_]*_)?ARDOQ_WORKSPACE_ID$")
_FLAG = re.compile(r"^connector\.[a-z][a-z0-9_]*\.enabled$")
_PROVIDER = re.compile(r"^[a-z][a-z0-9]{0,31}$")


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
class OwnedApart:
    """The component types a source pushes that are not its own: ``owner`` is
    the name they are kept under in Ardoq, so the source's tree never takes one
    of them for an orphan of its own, nor the other way."""

    owner: str
    resource_types: Tuple[str, ...]


@dataclass(frozen=True)
class Source:
    """A source of records.

    ``name`` is the name its connector publishes under and ``workspace`` the role
    of the workspace it pushes to. A source the API lists has an ``api_id``, a
    ``display_name``, a ``kind`` and a ``flag``; one that rides with another
    source's connector (``listed=False``) has none of them. ``canonical`` is off
    for a source the canonical model keeps no tables for. ``provider`` is the
    token a manifest or a configuration item names the source's resources by,
    and ``traits`` says what the source is (the ``TRAIT_`` names above).
    ``stage`` is when its tree is pushed (one of ``PUSH_STAGES``), and
    ``owned_apart`` the component types it pushes under another owner's name.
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
    provider: str = ""
    traits: Tuple[str, ...] = ()
    stage: str = STAGE_ESTATE
    owned_apart: Tuple[OwnedApart, ...] = ()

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

# What the four public clouds are, and what any source that discovers machines is.
_MACHINES: Tuple[str, ...] = (TRAIT_RUNTIME, TRAIT_CMDB_NAMED, TRAIT_MACHINE_DISCOVERY)
_CLOUD: Tuple[str, ...] = (TRAIT_CLOUD, *_MACHINES)

# In the order the API lists them.
SOURCES: Tuple[Source, ...] = (
    Source(
        "Azure",
        "azure",
        "azure",
        "Azure Resource Graph",
        "cloud",
        "connector.azure.enabled",
        provider="azure",
        traits=_CLOUD,
    ),
    Source(
        "AWS",
        "aws",
        "aws",
        "AWS Cloud Control",
        "cloud",
        "connector.aws.enabled",
        provider="aws",
        traits=_CLOUD,
    ),
    Source(
        "GCP",
        "gcp",
        "gcp",
        "GCP Cloud Asset",
        "cloud",
        "connector.gcp.enabled",
        provider="gcp",
        traits=_CLOUD,
    ),
    Source(
        "OCI",
        "oci",
        "oci",
        "OCI Resource Search",
        "cloud",
        "connector.oci.enabled",
        provider="oci",
        traits=_CLOUD,
    ),
    Source(
        "VMware",
        "vmware",
        "vmware",
        "VMware vSphere",
        "cloud",
        "connector.vmware.enabled",
        provider="vmware",
        traits=_MACHINES,
    ),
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
        # The knowledge base is published by the library migration, not by the
        # sync, and shares the threat models' workspace.
        owned_apart=(OwnedApart("IriusRiskLibrary", ("Threat", "Weakness", "Countermeasure")),),
    ),
    # The threat library the IriusRisk connector publishes beside its models.
    Source("IriusRiskLibrary", "iriusrisk", listed=False),
    Source(
        ANSIBLE_SOURCE,
        "ansible",
        "ansible",
        "Ansible AWX",
        "automation",
        "connector.ansible.enabled",
        provider="ansible",
        traits=(TRAIT_CMDB_NAMED, TRAIT_MACHINE_DISCOVERY),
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
        SERVICENOW_SOURCE,
        "servicenow",
        "servicenow",
        "ServiceNow CMDB",
        "cmdb",
        "connector.servicenow.enabled",
        stage=STAGE_CMDB,
    ),
    Source(
        "Lucidchart",
        "lucidchart",
        "lucidchart",
        "Lucidchart",
        "diagramming",
        "connector.lucidchart.enabled",
        traits=(TRAIT_DRAWING,),
        stage=STAGE_DESIGNS,
        # The comparison's records are not the drawings' (ADR 0065).
        owned_apart=(
            OwnedApart(
                "Lucidchart design consistency", ("LucidDesignConsistency", "LucidDesignFinding")
            ),
        ),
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
        KUBERNETES_SOURCE,
        "kubernetes",
        "kubernetes",
        "Kubernetes",
        "container_platform",
        "connector.kubernetes.enabled",
        stage=STAGE_AFTER_ESTATE,
    ),
    Source(
        "ProductReference",
        "product_reference",
        "product_reference",
        "Product Reference Architectures",
        "reference_architecture",
        "connector.product_reference.enabled",
        canonical=False,
        stage=STAGE_PRODUCTS,
    ),
    Source(
        "ArchitectureScorecard",
        "architecture_scorecard",
        "architecture_scorecard",
        "Architecture Scorecards",
        "architecture_scoring",
        "connector.architecture_scorecard.enabled",
        traits=(TRAIT_STATEMENT,),
        stage=STAGE_SCORECARDS,
    ),
    Source(
        "TerraformCloud",
        "terraform_cloud",
        "terraform_cloud",
        "HCP Terraform",
        "infrastructure_as_code",
        "connector.terraform_cloud.enabled",
        stage=STAGE_CODE,
    ),
    Source(
        "EntraID",
        "identity",
        "entra_id",
        "Microsoft Entra ID",
        "identity",
        "connector.entra_id.enabled",
    ),
    Source(
        "AwsIam",
        "identity",
        "aws_iam",
        "AWS IAM",
        "identity",
        "connector.aws_iam.enabled",
        stage=STAGE_AFTER_ESTATE,
    ),
    Source(
        "GCPIdentity",
        "identity",
        "gcp_identity",
        "Google Cloud identity",
        "identity",
        "connector.gcp_identity.enabled",
        stage=STAGE_AFTER_ESTATE,
    ),
    Source(
        "OCIIdentity",
        "identity",
        "oci_identity",
        "Oracle Cloud identity",
        "identity",
        "connector.oci_identity.enabled",
        stage=STAGE_AFTER_ESTATE,
    ),
    Source(
        "Jira",
        "jira",
        "jira",
        "Jira",
        "work_management",
        "connector.jira.enabled",
        traits=(TRAIT_WORK,),
    ),
    Source(
        ARCHITECTURE_SOURCE,
        "architecture",
        "architecture_as_code",
        "Architecture manifest",
        "manifest",
        "connector.architecture_as_code.enabled",
        stage=STAGE_ARCHITECTURE,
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
    if source.stage not in PUSH_STAGES:
        raise SourceDescriptorError(f"Source {source.name}: unknown stage {source.stage!r}.")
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


def _check_traits(source: Source) -> None:
    unknown = sorted(set(source.traits) - set(TRAITS))
    if unknown or len(set(source.traits)) != len(source.traits):
        raise SourceDescriptorError(
            f"Source {source.name}: each trait is one of {', '.join(TRAITS)}, named once."
        )
    traits = frozenset(source.traits)
    if bool(source.provider) != bool(traits & _PROVIDER_TRAITS):
        raise SourceDescriptorError(
            f"Source {source.name}: a provider is named by a source that is "
            f"{', '.join(sorted(_PROVIDER_TRAITS))}, and by no other."
        )
    if source.provider and not _PROVIDER.fullmatch(source.provider):
        raise SourceDescriptorError(
            f"Source {source.name}: the provider {source.provider!r} is not a lower-case token."
        )
    if TRAIT_CLOUD in traits and TRAIT_RUNTIME not in traits:
        raise SourceDescriptorError(
            f"Source {source.name}: a {TRAIT_CLOUD} source is a {TRAIT_RUNTIME} source too."
        )
    if traits & _APART_TRAITS and len(traits) > 1:
        raise SourceDescriptorError(
            f"Source {source.name}: a {TRAIT_DRAWING}, {TRAIT_WORK} or {TRAIT_STATEMENT} "
            "source has no other trait."
        )
    for kind, trait in _KIND_TRAITS.items():
        if (source.kind == kind) != (trait in traits):
            raise SourceDescriptorError(
                f"Source {source.name}: a source of kind {kind} has the trait {trait}, "
                "and no other source has it."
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
        _check_traits(source)
    _unique(tuple(s.name for s in sources), "Source")
    _unique(tuple(s.table_token for s in sources), "Source table name")
    _unique(tuple(s.api_id for s in sources if s.listed), "API id")
    _unique(tuple(s.flag for s in sources if s.listed), "Connector flag")
    _unique(tuple(s.provider for s in sources if s.provider), "Provider")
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


def sources_with(trait: str) -> Tuple[str, ...]:
    """The names of the sources that have ``trait``, in the order described."""
    if trait not in TRAITS:
        raise SourceDescriptorError(f"{trait!r} is not a trait.")
    return tuple(source.name for source in SOURCES if trait in source.traits)


def provider_sources() -> Dict[str, str]:
    """Provider token to source name for the sources a manifest binds a running
    resource to, in the order of the tokens."""
    bound = sorted((s for s in SOURCES if TRAIT_RUNTIME in s.traits), key=lambda s: s.provider)
    return {source.provider: source.name for source in bound}


# Sources that discover running resources: each of their nodes runs somewhere.
RUNTIME_SOURCES: Tuple[str, ...] = tuple(sorted(provider_sources().values()))


def bound_first(trait: str) -> Tuple[str, ...]:
    """The sources that have ``trait``: those a manifest binds to first, in the
    order of their provider tokens, then the others in the order described. The
    lists of discovering sources have always been written in this order, and
    one of them is read into a statement."""
    bound = tuple(provider_sources().values())
    named = sources_with(trait)
    return (
        *(name for name in bound if name in named),
        *(name for name in named if name not in bound),
    )


def table_tokens_with(trait: str) -> Tuple[str, ...]:
    """The table tokens of the sources that have ``trait``, in the order of the tokens."""
    return tuple(sorted(SOURCES_BY_NAME[name].table_token for name in sources_with(trait)))


def workspaces_with(trait: str) -> Tuple[str, ...]:
    """The workspace role of each source that has ``trait``, in the order described."""
    return tuple(SOURCES_BY_NAME[name].workspace for name in sources_with(trait))


def stage_of(source: str) -> str:
    """The stage ``source`` is pushed in; a source that is not described is
    pushed with the estate."""
    described = SOURCES_BY_NAME.get(source)
    return described.stage if described is not None else STAGE_ESTATE


def sources_in_stage(stage: str) -> FrozenSet[str]:
    """The sources whose tree is pushed in ``stage``."""
    return frozenset(source.name for source in SOURCES if source.stage == stage)


def reads_native_delta(source: str) -> bool:
    """Whether ``source`` is read as changes since the last run, from its own
    record of them, and not whole."""
    described = SOURCES_BY_NAME.get(source)
    return described is not None and described.sync_mode == SYNC_MODE_NATIVE_DELTA


def apart_owner(source: str, resource_type: Optional[str]) -> Optional[str]:
    """The owner ``source`` pushes ``resource_type`` under when it is not the
    source itself, or None when the source owns it."""
    described = SOURCES_BY_NAME.get(source)
    if described is None:
        return None
    for apart in described.owned_apart:
        if resource_type in apart.resource_types:
            return apart.owner
    return None
