"""Generated artefacts and connectivity checks for scripts/bootstrap_platform.py.

Writes the directory skeleton, the baseline architecture repository, the API
Management named values, the environment file and the Terraform variables, each
inside the target directory and never over an existing file without
``overwrite``. ``verify_connectivity`` calls each Ardoq environment with a token
read from the environment. Standard library only, like the script that imports it.
"""

# This module and its siblings are one script split by responsibility; their
# underscore names are private to the bootstrap package, not to each file.
# pyright: reportPrivateUsage=false

import json
import os
import ssl
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple
from urllib.parse import quote

from _bootstrap_schema import (
    FIELDS,
    PlatformParameters,
    canonical_schemas,
    environment_workspace_routes,
    read_bounded_file,
)
from _bootstrap_validators import (
    CANONICAL_SCHEMA_DEFAULTS,
    DEFAULT_ARCHITECTURE_REPOSITORY,
    ENVIRONMENT_PRIORITIES,
    MAX_NAMED_VALUE_LENGTH,
    ConnectivityError,
    ParameterError,
    _is_list,
    _is_mapping,
    ascii_int,
    compact_json,
    printable,
)

ARM_NAMED_VALUE_API_VERSION = "2024-05-01"
ARM_TEMPLATE_SCHEMA = (
    "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
)

OUTPUT_DIR = ".bootstrap"
NAMED_VALUES_FILE = f"{OUTPUT_DIR}/apim-named-values.json"
ENV_FILE = f"{OUTPUT_DIR}/ardoq-sync.env"
SAVED_PARAMETERS_FILE = f"{OUTPUT_DIR}/platform_parameters.json"
TFVARS_FILE = "infra/terraform/terraform.tfvars"

# The JSON Schema editors validate declaration files against; the seeded repository
# gets the copy the example repository keeps.
ARCHITECTURE_SCHEMA_PATH = ".schema/architecture-v2.schema.json"
ARCHITECTURE_SCHEMA_SOURCE = (
    Path(__file__).resolve().parent.parent
    / "examples"
    / "architecture-repository"
    / ARCHITECTURE_SCHEMA_PATH
)
MAX_ARCHITECTURE_SCHEMA_BYTES = 256 * 1024

HTTP_TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
# The name of the variable holding a token, not a credential.
TOKEN_ENV_TEMPLATE = "ARDOQ_API_TOKEN_{priority}"  # noqa: S105


# --- Path containment and writing -------------------------------------------


def contained_path(root: Path, relative: str) -> Path:
    """``root / relative`` resolved with realpath; raises ValueError outside ``root``."""
    if not relative or os.path.isabs(relative) or "\x00" in relative:
        raise ValueError(f"{printable(relative)!r} must be a relative path.")
    base = os.path.realpath(root)
    target = os.path.realpath(os.path.join(base, relative))
    if os.path.commonpath([base, target]) != base:
        raise ValueError(f"{printable(relative)!r} resolves outside {printable(base)}.")
    return Path(target)


@dataclass
class WriteResult:
    path: str
    action: str


@dataclass
class Writer:
    """Creates files and directories under ``root``; never replaces without ``overwrite``."""

    root: Path
    dry_run: bool
    overwrite: bool
    results: List[WriteResult] = field(default_factory=list[WriteResult])

    def _record(self, relative: str, action: str) -> None:
        self.results.append(WriteResult(relative, action))

    def directory(self, relative: str) -> None:
        target = contained_path(self.root, relative)
        if target.is_dir():
            self._record(relative + "/", "exists")
        elif self.dry_run:
            self._record(relative + "/", "would create")
        else:
            target.mkdir(parents=True, exist_ok=True)
            self._record(relative + "/", "created")

    def file(self, relative: str, content: str, mode: int = 0o600) -> None:
        target = contained_path(self.root, relative)
        exists = os.path.lexists(target)
        if exists and not self.overwrite:
            self._record(relative, "kept (exists; --overwrite replaces it)")
            return
        if self.dry_run:
            self._record(relative, "would replace" if exists else "would create")
            return
        target.parent.mkdir(parents=True, exist_ok=True)
        data = content.encode("utf-8")
        if exists:
            self._replace(target, data, mode)
            self._record(relative, "replaced")
        else:
            self._create(target, data, mode)
            self._record(relative, "created")

    @staticmethod
    def _create(target: Path, data: bytes, mode: int) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags, mode)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
        except BaseException:
            # A failed write leaves no partial file for the next run to keep.
            os.unlink(target)
            raise

    @staticmethod
    def _replace(target: Path, data: bytes, mode: int) -> None:
        fd, temp_name = tempfile.mkstemp(dir=target.parent, prefix=".bootstrap-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.chmod(temp_name, mode)
            os.replace(temp_name, target)
        except BaseException:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
            raise


# --- Generated artefacts ----------------------------------------------------

# Only the directories that receive the generated files: an operator's output
# directory gets no empty copy of this repository's source layout.
SCAFFOLD_DIRECTORIES = (OUTPUT_DIR, "infra/terraform")


def named_values(parameters: PlatformParameters) -> List[Tuple[str, Any, bool]]:
    """(name, value, is_key_vault_reference) for every set field with a named value."""
    entries: List[Tuple[str, Any, bool]] = []
    for item in FIELDS:
        if item.named_value is None or item.path not in parameters.values:
            continue
        value = parameters.values[item.path]
        if item.kind == "secret":
            entries.append((item.named_value, value["keyVaultSecretId"], True))
        elif item.kind == "registry":
            entries.append((item.named_value, compact_json(value), False))
        elif item.kind == "list":
            entries.append((item.named_value, ",".join(value), False))
        else:
            entries.append((item.named_value, str(value), False))
    for name, value, _ in entries:
        if not value or len(value) > MAX_NAMED_VALUE_LENGTH:
            raise ParameterError(f"Named value {name} must be 1-{MAX_NAMED_VALUE_LENGTH} chars.")
    return entries


def _arm_literal(value: str) -> str:
    # ARM evaluates a string that starts with "[" as an expression; "[[" escapes it.
    return "[" + value if value.startswith("[") else value


def arm_template(parameters: PlatformParameters) -> str:
    identity = parameters.get(("azure", "keyVaultIdentityClientId"))
    resources: List[Dict[str, Any]] = []
    for name, value, from_key_vault in named_values(parameters):
        properties: Dict[str, Any] = {"displayName": name}
        if from_key_vault:
            key_vault: Dict[str, str] = {"secretIdentifier": value}
            if identity:
                key_vault["identityClientId"] = identity
            properties.update(secret=True, keyVault=key_vault)
        else:
            properties.update(secret=False, value=_arm_literal(value))
        resources.append(
            {
                "type": "Microsoft.ApiManagement/service/namedValues",
                "apiVersion": ARM_NAMED_VALUE_API_VERSION,
                "name": f"[format('{{0}}/{{1}}', parameters('apimServiceName'), '{name}')]",
                "properties": properties,
            }
        )
    template = {
        "$schema": ARM_TEMPLATE_SCHEMA,
        "contentVersion": "1.0.0.0",
        "metadata": {
            "description": "ardoq-sync API Management named values, generated by "
            "scripts/bootstrap_platform.py. Secrets are Key Vault references; "
            "no secret value is stored here."
        },
        "parameters": {
            "apimServiceName": {
                "type": "string",
                "defaultValue": parameters.get(("azure", "apimServiceName")),
            }
        },
        "resources": resources,
    }
    return json.dumps(template, indent=2, ensure_ascii=True) + "\n"


def env_file(parameters: PlatformParameters) -> str:
    lines = [
        "# Generated by scripts/bootstrap_platform.py. SecretsManager reads these to reach",
        "# API Management; every other setting is an APIM named value. No secret is stored here.",
        f"AZURE_SUBSCRIPTION_ID={parameters.get(('azure', 'subscriptionId'))}",
        f"RESOURCE_GROUP_NAME={parameters.get(('azure', 'apimResourceGroupName'))}",
        f"APIM_SERVICE_NAME={parameters.get(('azure', 'apimServiceName'))}",
    ]
    return "\n".join(lines) + "\n"


def _hcl_string(value: str) -> str:
    # JSON string escapes are valid HCL; "${" and "%{" would start a template.
    return json.dumps(value, ensure_ascii=True).replace("${", "$${").replace("%{", "%%{")


def _hcl_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if _is_list(value):
        return "[" + ", ".join(_hcl_value(item) for item in value) + "]"
    if _is_mapping(value):
        return (
            "{ "
            + ", ".join(f"{_hcl_string(str(k))} = {_hcl_value(v)}" for k, v in value.items())
            + " }"
        )
    return _hcl_string(str(value))


def tfvars(parameters: PlatformParameters) -> str:
    lines = [
        "# Generated by scripts/bootstrap_platform.py. No value here is a secret: the sync's",
        "# client secret stays in the Databricks secret scope and the API uses its managed",
        "# identity. Ignored by git (*.tfvars).",
        "",
    ]
    # A registry is a JSON string variable, as compact as its named value.
    entries: List[Tuple[str, Any]] = [
        (
            f.tfvar,
            compact_json(parameters.values[f.path])
            if f.kind == "registry"
            else parameters.values[f.path],
        )
        for f in FIELDS
        if f.tfvar and f.path in parameters.values and _emits_tfvar(f.tfvar, parameters)
    ]
    # Terraform names the schemas as one object; they must equal the named values.
    if any(
        ("databricks", "canonical", "schemas", key) in parameters.values
        for key, _, _ in CANONICAL_SCHEMA_DEFAULTS
    ):
        entries.append(("canonical_schemas", canonical_schemas(parameters)))
    width = max(len(name) for name, _ in entries)
    lines += [f"{name.ljust(width)} = {_hcl_value(value)}" for name, value in entries]
    return "\n".join(lines) + "\n"


def _emits_tfvar(name: str, parameters: PlatformParameters) -> bool:
    """The Cribl URL goes to Terraform when the canonical job has a token key for it or
    when the API forwards its logs to Cribl."""
    if name != "canonical_cribl_ingest_url":
        return True
    return ("databricks", "canonical", "criblTokenKey") in parameters.values or bool(
        parameters.get(("api", "forwardLogs"), False)
    )


def _json(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=True) + "\n"


def baseline_repository() -> Dict[str, str]:
    """A minimal modular C4 repository that loads cleanly and passes every policy."""
    tier1_node = {
        "multiZone": True,
        "encryptionAtRest": True,
        "encryptionInTransit": True,
        "monitored": True,
        "backupRetentionDays": 35,
        "rtoMinutes": 30,
        "rpoMinutes": 5,
    }
    return {
        ARCHITECTURE_SCHEMA_PATH: read_bounded_file(
            ARCHITECTURE_SCHEMA_SOURCE, MAX_ARCHITECTURE_SCHEMA_BYTES, "Architecture schema"
        ),
        "README.md": (
            "# Baseline architecture repository\n\n"
            "Seeded by `scripts/bootstrap_platform.py`. Replace the example elements with\n"
            "your own; the layout and file contracts are described in\n"
            "`docs/architecture_as_code.md` in the ardoq-sync repository.\n\n"
            "Declaration files may be JSON or YAML. `.schema/architecture-v2.schema.json`\n"
            "is their JSON Schema: point the editor's YAML or JSON schema setting at it,\n"
            "or start a YAML file with\n"
            "`# yaml-language-server: $schema=../.schema/architecture-v2.schema.json`.\n\n"
            "Validate and render diagrams with:\n\n"
            "```bash\n"
            "python -m ardoq_sync.architecture.policy_engine <this directory>\n"
            "python -m ardoq_sync.architecture.diagrams <this directory> "
            "--out <this directory>/11-diagrams\n"
            "```\n\n"
            "Technology-product diagrams of the sync's staged inventory, with this\n"
            "repository's relationships rolled up to the products its elements run on:\n\n"
            "```bash\n"
            "python -m ardoq_sync.architecture.diagrams <this directory> --products "
            "--inventory <staged files> --out <output directory>\n"
            "```\n"
        ),
        "01-context/system.json": _json(
            {
                "schemaVersion": 2,
                "elements": [
                    {
                        "id": "end-user",
                        "name": "End User",
                        "type": "Person",
                        "description": "A person using the example system.",
                        "relationships": [{"target": "example-web", "typeId": "Uses"}],
                    },
                    {
                        "id": "example-system",
                        "name": "Example System",
                        "type": "Software System",
                        "description": "Replace with the system this repository describes.",
                    },
                ],
            }
        ),
        "02-containers/system.json": _json(
            {
                "schemaVersion": 2,
                "elements": [
                    {
                        "id": "example-web",
                        "name": "Example Web",
                        "type": "Web Application",
                        "parentId": "example-system",
                        "description": "Browser front end.",
                        "technologies": [{"name": "nginx"}],
                        "exposure": "public",
                        "relationships": [{"target": "example-api", "typeId": "Uses"}],
                    },
                    {
                        "id": "example-api",
                        "name": "Example API",
                        "type": "API",
                        "parentId": "example-system",
                        "description": "REST API behind the front end.",
                        "technologies": [{"name": "Python", "version": "3.12"}],
                        "exposure": "internal",
                        "nfr": {"tier": 2, "rtoMinutes": 240, "rpoMinutes": 60},
                    },
                    {
                        "id": "example-database",
                        "name": "Example Database",
                        "type": "Database",
                        "parentId": "example-system",
                        "description": "System of record.",
                        "technologies": [{"name": "PostgreSQL", "version": "16.4"}],
                        "nfr": {
                            "tier": 1,
                            "rtoMinutes": 60,
                            "rpoMinutes": 15,
                            "encryptionAtRest": True,
                        },
                    },
                ],
            }
        ),
        "03-components/example-api.json": _json(
            {
                "schemaVersion": 2,
                "elements": [
                    {
                        "id": "request-handler",
                        "name": "Request Handler",
                        "type": "Controller",
                        "parentId": "example-api",
                        "description": "Serves the API's requests.",
                        "technologies": [{"name": "FastAPI"}],
                        "relationships": [{"target": "example-database", "typeId": "Uses"}],
                    },
                ],
            }
        ),
        "04-deployment/production.json": _json(
            {
                "schemaVersion": 2,
                "elements": [
                    {
                        "id": "production",
                        "name": "Production",
                        "type": "Deployment Environment",
                        "description": "Production environment.",
                    },
                    {
                        "id": "production-cluster",
                        "name": "Production Cluster",
                        "type": "Kubernetes Cluster",
                        "parentId": "production",
                        "nfr": tier1_node,
                    },
                ],
                "deployments": [
                    {"elementId": "example-web", "nodeId": "production-cluster"},
                    {"elementId": "example-api", "nodeId": "production-cluster"},
                    {"elementId": "example-database", "nodeId": "managed-database"},
                ],
            }
        ),
        "05-infrastructure/managed.json": _json(
            {
                "schemaVersion": 2,
                "elements": [
                    {
                        "id": "managed-database",
                        "name": "Managed PostgreSQL",
                        "type": "Managed Database",
                        "parentId": "production",
                        "nfr": tier1_node,
                    },
                ],
            }
        ),
        "06-security/risks.json": _json(
            {
                "schemaVersion": 2,
                "risks": [
                    {
                        "id": "RISK-0001",
                        "category": "data-protection",
                        "statement": "Records could be read by a caller without a valid token.",
                        "likelihood": "low",
                        "impact": "high",
                        "riskOwner": "example-team",
                        "reviewCadence": "quarterly",
                        "componentIds": ["example-api"],
                        "controlRefs": ["policy/authenticate-every-call"],
                    },
                ],
            }
        ),
        "07-interfaces/interfaces.json": _json(
            {
                "schemaVersion": 2,
                "interfaces": [
                    {
                        "id": "example-rest-api",
                        "elementId": "example-api",
                        "kind": "api",
                        "exposure": "internal",
                        "protocol": "HTTPS",
                        "authentication": "OAuth2",
                        "tlp": "GREEN",
                    },
                    {
                        "id": "example-web-ui",
                        "elementId": "example-web",
                        "kind": "protocol",
                        "exposure": "public",
                        "protocol": "HTTPS",
                        "authentication": "OIDC",
                        "tlp": "CLEAR",
                    },
                ],
            }
        ),
        "08-requirements/REQ-0001-baseline.md": (
            "---\nid: REQ-0001\ntitle: Users can read their records\nstatus: approved\n"
            "elements: [example-web, example-api]\n---\n\n"
            "# Users can read their records\n\nA signed-in user sees their own records.\n"
        ),
        "09-decisions/0001-use-managed-postgresql.md": (
            "---\nstatus: accepted\ndate: 2026-01-01\n"
            "elements: [example-database, managed-database]\n---\n\n"
            "# Use managed PostgreSQL\n\n## Context and Problem Statement\n\n"
            "The system of record needs point-in-time restore.\n\n## Decision Outcome\n\n"
            "Chosen option: a zone-redundant managed PostgreSQL service.\n"
        ),
        "10-standards/technology-catalog.md": (
            "# Approved technology catalogue\n\n"
            "| Name | Status | CPE | Replacement | Owner |\n|---|---|---|---|---|\n"
            "| nginx | approved | | | platform-team |\n"
            "| Python | approved | | | platform-team |\n"
            "| FastAPI | approved | | | platform-team |\n"
            "| PostgreSQL | approved | cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:* | | "
            "data-team |\n"
        ),
        "policies/resiliency.json": _json(
            {
                "schemaVersion": 2,
                "policies": [
                    {
                        "id": "critical-systems-resilient",
                        "description": "Critical systems must be multi-zone, encrypted, "
                        "monitored and backed up.",
                        "kind": "nfr-resiliency",
                        "tiers": [1],
                        "riskImpacts": ["critical"],
                        "requires": [
                            "multiZone",
                            "encryptionAtRest",
                            "encryptionInTransit",
                            "monitored",
                            "backup",
                        ],
                        "minBackupRetentionDays": 7,
                    },
                    {
                        "id": "decisions-name-their-scope",
                        "description": "Accepted decisions name the elements they affect.",
                        "kind": "adr-completeness",
                        "requireElements": True,
                    },
                ],
            }
        ),
    }


def scaffold(writer: Writer, parameters: PlatformParameters) -> Optional[str]:
    """Creates the output directories and seeds the C4 baseline; returns a note when
    seeding is skipped."""
    for directory in SCAFFOLD_DIRECTORIES:
        writer.directory(directory)
    repository = parameters.get(
        ("scaffold", "architectureRepositoryPath"), DEFAULT_ARCHITECTURE_REPOSITORY
    )
    target = contained_path(writer.root, repository)
    if target.exists() and (not target.is_dir() or any(target.iterdir())):
        # Mixing baseline files into an existing repository would collide on element IDs.
        return f"{repository} already has content; the C4 baseline was not seeded."
    for relative, content in baseline_repository().items():
        writer.file(f"{repository}/{relative}", content, mode=0o644)
    return None


# --- Connectivity -----------------------------------------------------------


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect would resend the bearer token to a host nobody validated."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


Opener = Callable[[urllib.request.Request, float], Any]


def default_opener() -> Opener:
    opener = urllib.request.build_opener(
        _RefuseRedirects(), urllib.request.HTTPSHandler(context=ssl.create_default_context())
    )

    def open_url(request: urllib.request.Request, timeout: float) -> Any:
        # The URL is an https URL that https_url() validated.
        return opener.open(request, timeout=timeout)  # noqa: S310

    return open_url


def _fetch_reference_types(
    base_url: str,
    workspace: str,
    token: str,
    org_label: Optional[str],
    opener: Opener,
) -> Tuple[Set[int], Set[str]]:
    """Reference type ids and names from GET /api/v2/workspaces/{id}/context."""
    url = f"{base_url}/api/v2/workspaces/{quote(workspace, safe='')}/context"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    if org_label:
        headers["X-org"] = org_label
    # base_url passed https_url(), so the scheme is https.
    request = urllib.request.Request(url, headers=headers, method="GET")  # noqa: S310
    try:
        with opener(request, HTTP_TIMEOUT_SECONDS) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        raise ConnectivityError(f"workspace {workspace}: HTTP {error.code}") from error
    except (urllib.error.URLError, OSError) as error:
        reason = getattr(error, "reason", error)
        raise ConnectivityError(f"workspace {workspace}: {printable(reason)}") from error
    if len(body) > MAX_RESPONSE_BYTES:
        raise ConnectivityError(f"workspace {workspace}: response larger than expected")
    try:
        context = json.loads(body)
    except ValueError as error:
        raise ConnectivityError(f"workspace {workspace}: response is not JSON") from error
    entries = context.get("referenceTypes") if _is_mapping(context) else None
    if not _is_list(entries):
        raise ConnectivityError(f"workspace {workspace}: response has no referenceTypes")
    ids: Set[int] = set()
    names: Set[str] = set()
    for entry in entries:
        if not _is_mapping(entry):
            continue
        type_id, name = entry.get("type"), entry.get("name")
        if isinstance(type_id, int):
            ids.add(type_id)
        if isinstance(name, str):
            names.add(name)
    return ids, names


# Reference types the sync uses in every workspace, those used only in the
# architecture workspace (pattern conformance, cross-workspace links), the threat
# intelligence links, and those used only in the IriusRisk workspace, where
# threat-engine links start. ardoq_sync.architecture.ardoq_blueprint.REFERENCE_TYPES
# holds the same; this module reads the standard library only, so
# tests/test_bootstrap_readiness.py keeps the two equal.
_EVERY_WORKSPACE_TYPES = ("contains", "connects")
# Threat intelligence is added to the architecture tree and, when threat
# intelligence is configured, to the GitHub and ServiceNow trees.
_THREAT_INTEL_TYPES = ("affects", "targets", "uses")
_THREAT_INTEL_SECTIONS = ("gti", "sentinel")
_ARCHITECTURE_TYPES = (
    "conformsTo",
    "calmUses",
    "calmFlowsTo",
    "repositoryLink",
    "threatLink",
    "architectureRuntimeLink",
)
_IRIUSRISK_TYPES = ("threatEngineLink",)
# Every ServiceNow link starts in the ServiceNow workspace (ADR 0022).
_SERVICENOW_TYPES = (
    "servicenowDiscoveryRuntimeLink",
    "servicenowDogTagAppLink",
    "servicenowDogTagTechProductLink",
)
# The link from a managed resource starts in the HCP Terraform workspace.
_TERRAFORM_TYPES = ("terraformManagedLink",)
# The link from a cluster starts in the Kubernetes workspace.
_KUBERNETES_TYPES = ("kubernetesCloudLink",)
# The link from an IAM role starts in the identity workspace.
_AWS_IAM_TYPES = ("awsIamResourceLink",)
# The link from a Google Cloud service account starts in the identity workspace.
_GCP_IDENTITY_TYPES = ("gcpIdentityResourceLink",)
# The link from a dynamic group starts in the identity workspace.
_OCI_IDENTITY_TYPES = ("ociIdentityResourceLink",)
# The link from a design element starts in the design workspace.
_DESIGN_TYPES = ("designRunningLink",)
# The references of the cloud network model, each between two components of one
# cloud's workspace; the engine sends them only with the model switched on.
_NETWORK_ROLES = ("azure", "aws", "gcp", "oci")
_NETWORK_TYPES = (
    "networkLocationLink",
    "networkPeeringLink",
    "networkAttachmentLink",
    "networkRouteLink",
    "networkRuleLink",
)
# The reference from a VMware server to each server it calls, in the VMware
# workspace; the engine sends it only with Azure Migrate's dependencies on.
_VMWARE_DEPENDENCY_TYPES = ("vmwareDependencyLink",)
# What a ServiceNow architecture decision governs, in the ServiceNow workspace; the
# engine sends it only with the decisions on, so it is looked for only when named.
_DECISION_TYPES = ("servicenowDecisionLink",)
# What the engine uses for a reference type the parameter file leaves unset: the
# CALM links, the network model's, VMware's dependencies, ServiceNow's decisions
# and the two every workspace holds by their default names, and the threat links
# the connection type (ardoq_blueprint.effective_reference_types).
_DEFAULT_REFERENCE_NAMES: Mapping[str, str] = {
    "contains": "Contains",
    "connects": "Connects",
    "calmUses": "Uses",
    "calmFlowsTo": "Flows To",
    "networkLocationLink": "Located In",
    "networkPeeringLink": "Peers With",
    "networkAttachmentLink": "Attached To",
    "networkRouteLink": "Routes Through",
    "networkRuleLink": "Governed By",
    "vmwareDependencyLink": "Depends On",
    "servicenowDecisionLink": "Governs",
}
_FALLBACK_REFERENCE_KEYS: Mapping[str, str] = {
    "affects": "connects",
    "targets": "connects",
    "uses": "connects",
}
# The roles whose sources push to the default workspace when their own is unset,
# as the engine's DEFAULT_WORKSPACE_SOURCES; ServiceNow's sources do not.
_DEFAULT_WORKSPACE_ROLES = ("architecture", "iriusrisk", "lucidchart")


def _workspace_of(parameters: PlatformParameters, role: str) -> Optional[str]:
    own = parameters.get(("ardoq", "workspaces", role))
    if own or role not in _DEFAULT_WORKSPACE_ROLES:
        return own or None
    return parameters.get(("ardoq", "workspaces", "default")) or None


def _effective_reference_types(parameters: PlatformParameters) -> Dict[str, object]:
    """Each reference type key with the number or name the engine will use."""
    keys = (
        _EVERY_WORKSPACE_TYPES
        + _ARCHITECTURE_TYPES
        + _THREAT_INTEL_TYPES
        + _IRIUSRISK_TYPES
        + _SERVICENOW_TYPES
        + _TERRAFORM_TYPES
        + _KUBERNETES_TYPES
        + _AWS_IAM_TYPES
        + _GCP_IDENTITY_TYPES
        + _OCI_IDENTITY_TYPES
        + _DESIGN_TYPES
        + _NETWORK_TYPES
        + _VMWARE_DEPENDENCY_TYPES
        + _DECISION_TYPES
    )
    resolved: Dict[str, object] = {}
    for key in keys:
        value = parameters.get(("ardoq", "referenceTypes", key))
        if value is not None and value != "":
            resolved[key] = value
    for key, name in _DEFAULT_REFERENCE_NAMES.items():
        resolved.setdefault(key, name)
    for key, fallback in _FALLBACK_REFERENCE_KEYS.items():
        resolved.setdefault(key, resolved[fallback])
    return resolved


def _reference_type_found(wanted: object, ids: Set[int], names: Set[str]) -> bool:
    """As the engine's parse_reference_type reads a setting: a number, or a string
    of one to eighteen ASCII digits, is a type's ID; any other string is its name."""
    if isinstance(wanted, bool):
        return False
    if isinstance(wanted, int):
        return wanted in ids
    text = str(wanted).strip()
    number = ascii_int(text)
    return text in names if number is None else number in ids


def threat_intel_configured(parameters: PlatformParameters) -> bool:
    """Whether the parameter file configures a threat intelligence provider."""
    return any(name in parameters.sections for name in _THREAT_INTEL_SECTIONS)


def _workspace_checks(
    parameters: PlatformParameters, routes: Mapping[str, str]
) -> List[Tuple[str, Tuple[str, ...]]]:
    """Each workspace one environment is checked in, under its own ID, with the
    reference types it must hold; the default workspace first. A workspace that
    plays two roles is fetched once, for the types of both. A role with no
    workspace, as the engine resolves it, is not checked."""

    def configured(key: str) -> bool:
        return parameters.get(("ardoq", "referenceTypes", key)) is not None

    def enriched(source: str) -> Tuple[str, ...]:
        intel = threat_intel_configured(parameters)
        return _THREAT_INTEL_TYPES if intel and source in parameters.sections else ()

    roles: List[Tuple[Optional[str], Tuple[str, ...]]] = [
        (_workspace_of(parameters, "default"), _EVERY_WORKSPACE_TYPES),
        (
            _workspace_of(parameters, "architecture"),
            _EVERY_WORKSPACE_TYPES + _ARCHITECTURE_TYPES + _THREAT_INTEL_TYPES,
        ),
    ]
    if configured("threatEngineLink"):
        roles.append(
            (_workspace_of(parameters, "iriusrisk"), _EVERY_WORKSPACE_TYPES + _IRIUSRISK_TYPES)
        )
    servicenow = _SERVICENOW_TYPES if any(configured(key) for key in _SERVICENOW_TYPES) else ()
    if servicenow or enriched("servicenow"):
        roles.append(
            (
                _workspace_of(parameters, "servicenow"),
                _EVERY_WORKSPACE_TYPES + servicenow + enriched("servicenow"),
            )
        )
    if configured("terraformManagedLink"):
        roles.append(
            (
                _workspace_of(parameters, "terraform_cloud"),
                _EVERY_WORKSPACE_TYPES + _TERRAFORM_TYPES,
            )
        )
    if configured("kubernetesCloudLink"):
        roles.append(
            (
                _workspace_of(parameters, "kubernetes"),
                _EVERY_WORKSPACE_TYPES + _KUBERNETES_TYPES,
            )
        )
    if configured("awsIamResourceLink"):
        roles.append(
            (
                _workspace_of(parameters, "identity"),
                _EVERY_WORKSPACE_TYPES + _AWS_IAM_TYPES,
            )
        )
    if configured("gcpIdentityResourceLink"):
        roles.append(
            (
                _workspace_of(parameters, "identity"),
                _EVERY_WORKSPACE_TYPES + _GCP_IDENTITY_TYPES,
            )
        )
    if configured("ociIdentityResourceLink"):
        roles.append(
            (
                _workspace_of(parameters, "identity"),
                _EVERY_WORKSPACE_TYPES + _OCI_IDENTITY_TYPES,
            )
        )
    if configured("designRunningLink"):
        roles.append(
            (
                _workspace_of(parameters, "lucidchart"),
                _EVERY_WORKSPACE_TYPES + _DESIGN_TYPES,
            )
        )
    if any(configured(key) for key in _NETWORK_TYPES):
        roles.extend(
            (_workspace_of(parameters, role), _EVERY_WORKSPACE_TYPES + _NETWORK_TYPES)
            for role in _NETWORK_ROLES
        )
    if configured("vmwareDependencyLink"):
        roles.append(
            (
                _workspace_of(parameters, "vmware"),
                _EVERY_WORKSPACE_TYPES + _VMWARE_DEPENDENCY_TYPES,
            )
        )
    if configured("servicenowDecisionLink"):
        roles.append(
            (
                _workspace_of(parameters, "servicenow"),
                _EVERY_WORKSPACE_TYPES + _DECISION_TYPES,
            )
        )
    if enriched("github"):
        roles.append(
            (_workspace_of(parameters, "github"), _EVERY_WORKSPACE_TYPES + enriched("github"))
        )
    checks: Dict[str, List[str]] = {}
    for workspace, keys in roles:
        if workspace is None:
            continue
        merged = checks.setdefault(str(routes.get(workspace, workspace)), [])
        merged.extend(key for key in keys if key not in merged)
    return [(workspace, tuple(keys)) for workspace, keys in checks.items()]


def verify_connectivity(
    parameters: PlatformParameters,
    environ: Mapping[str, str],
    opener: Opener,
) -> List[str]:
    """One line per check; raises ConnectivityError listing every failure."""
    lines: List[str] = []
    failures: List[str] = []
    effective = _effective_reference_types(parameters)
    for name, priority in ENVIRONMENT_PRIORITIES.items():
        if name not in parameters.sections:
            continue
        base_url = parameters.get(("ardoq", "environments", name, "baseUrl"))
        org_label = parameters.get(("ardoq", "environments", name, "orgLabel"))
        token_variable = TOKEN_ENV_TEMPLATE.format(priority=priority)
        token = environ.get(token_variable, "")
        if not token:
            failures.append(f"{name}: set {token_variable} to verify this environment")
            continue
        # Each environment is checked under its own workspace IDs.
        routes = environment_workspace_routes(parameters, name)
        for workspace, keys in _workspace_checks(parameters, routes):
            try:
                ids, names = _fetch_reference_types(base_url, workspace, token, org_label, opener)
            except ConnectivityError as error:
                failures.append(f"{name}: {error}")
                continue
            missing: List[str] = []
            for key in keys:
                wanted = effective.get(key)
                if wanted is None:
                    continue
                if not _reference_type_found(wanted, ids, names):
                    missing.append(f"{key}={wanted}")
            if missing:
                failures.append(
                    f"{name}: workspace {workspace} lacks reference types {', '.join(missing)}"
                )
            else:
                lines.append(f"{name}: workspace {workspace} reachable; reference types present")
    if failures:
        raise ConnectivityError("\n".join(f"- {printable(f)}" for f in failures))
    return lines
