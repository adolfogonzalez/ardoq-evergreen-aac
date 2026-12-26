"""Loading and validating the parameter file of scripts/bootstrap_platform.py.

The field catalogue (``FIELDS``, the platform fields then the runtime fields),
reading the parameter file within its bounds, and the checks that span several
fields. Standard library only, like the script that imports it: it runs before
the ardoq_sync package is installed.
"""

# One script split by responsibility: underscore names are private to the
# bootstrap package, not to each file.
# pyright: reportPrivateUsage=false

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Tuple, TypeGuard

from _bootstrap_fields import (
    _SOURCES,
    PLATFORM_FIELDS,
    PUBLISH_TARGET_PATH,
    REQUIRED_TO_PUBLISH,
    SECTIONS,
    WORKSPACES,
    Field,
    KeyPath,
    Section,
)
from _bootstrap_runtime_fields import RUNTIME_FIELDS
from _bootstrap_validators import (
    CANONICAL_SCHEMA_DEFAULTS,
    COMMENT_KEY,
    ENVIRONMENT_PRIORITIES,
    MAX_PARAMETER_FILE_BYTES,
    PARAMETERS_SCHEMA_VERSION,
    PUBLISH_TARGET_NONE,
    VOLUMES_PREFIX,
    ParameterError,
    _is_mapping,
    printable,
)

FIELDS: Tuple[Field, ...] = PLATFORM_FIELDS + RUNTIME_FIELDS


def _is_json_object(value: object) -> TypeGuard[Dict[str, Any]]:
    """A decoded JSON object, whose keys are always strings."""
    return isinstance(value, dict)


# --- Loading and validation -------------------------------------------------


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParameterError(f"Duplicate key {printable(key, 64)!r} in the parameter file.")
        result[key] = value
    return result


def read_bounded_file(path: Path, limit: int, what: str) -> str:
    """Reads a regular file of at most ``limit`` bytes as UTF-8."""
    try:
        # O_NONBLOCK keeps a FIFO from blocking the open; fstat then rejects it.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ParameterError(f"{what} {printable(path)} is not a regular file.")
        except BaseException:
            os.close(fd)
            raise
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(limit + 1)
    except OSError as error:
        raise ParameterError(
            f"Cannot read {what} {printable(path)}: {printable(error.strerror or error)}"
        ) from error
    if len(data) > limit:
        raise ParameterError(f"{what} {printable(path)} is larger than {limit} bytes.")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ParameterError(f"{what} {printable(path)} is not UTF-8.") from error


def parse_json_object(text: str, what: str) -> Dict[str, Any]:
    try:
        parsed = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as error:
        raise ParameterError(
            f"{what} is not valid JSON (line {error.lineno}, column {error.colno})."
        ) from error
    if not _is_json_object(parsed):
        raise ParameterError(f"{what} must be a JSON object.")
    return parsed


def load_parameter_file(path: Path) -> Dict[str, Any]:
    return parse_json_object(
        read_bounded_file(path, MAX_PARAMETER_FILE_BYTES, "Parameter file"), "Parameter file"
    )


def _lookup(document: Mapping[str, Any], path: KeyPath) -> Tuple[bool, Any]:
    current: Any = document
    for key in path:
        if not _is_mapping(current) or key not in current:
            return False, None
        current = current[key]
    return True, current


def _known_containers() -> Dict[KeyPath, bool]:
    containers: Dict[KeyPath, bool] = {}
    for item in FIELDS:
        for depth in range(1, len(item.path)):
            containers[item.path[:depth]] = True
    return containers


def _reject_unknown_keys(document: Mapping[str, Any]) -> None:
    leaves = {f.path for f in FIELDS}
    containers = _known_containers()

    def walk(node: Mapping[str, Any], prefix: KeyPath) -> None:
        for key, value in node.items():
            if key == COMMENT_KEY or (not prefix and key == "schemaVersion"):
                continue
            path = (*prefix, key)
            where = ".".join(path)
            if path in leaves:
                continue
            if path not in containers:
                raise ParameterError(f"Unknown parameter {printable(where)}.")
            if not _is_json_object(value):
                raise ParameterError(f"{printable(where)} must be a JSON object.")
            walk(value, path)

    walk(document, ())


_ENVIRONMENTS_PATH: KeyPath = ("ardoq", "environments")


def publishes_nowhere(document: Mapping[str, Any]) -> bool:
    """Whether ``document`` describes a deployment with no Ardoq environment
    (ADR 0072): ``ardoq.publishTarget`` is ``none``, in any case."""
    _, target = _lookup(document, PUBLISH_TARGET_PATH)
    return isinstance(target, str) and target.strip().lower() == PUBLISH_TARGET_NONE


def is_environment_section(section: Section) -> bool:
    """Whether ``section`` describes an Ardoq environment or its workspaces."""
    return section.path[: len(_ENVIRONMENTS_PATH)] == _ENVIRONMENTS_PATH


def _section_present(document: Mapping[str, Any], section: Section) -> bool:
    if is_environment_section(section) and publishes_nowhere(document):
        # No environment exists, the production one included: none is asked
        # for, and one that is given is refused (_unpublished_problems).
        return False
    if not section.optional:
        return True
    present, value = _lookup(document, section.path)
    return present and isinstance(value, Mapping)


@dataclass
class PlatformParameters:
    """Validated parameters: field path -> normalised value, for set fields only."""

    values: Dict[KeyPath, Any]
    sections: Tuple[str, ...]

    def get(self, path: KeyPath, default: Any = None) -> Any:
        return self.values.get(path, default)


def validate_parameters(document: Mapping[str, Any]) -> PlatformParameters:
    """Checks every parameter, returning all problems at once as one ParameterError."""
    version = document.get("schemaVersion")
    if version != PARAMETERS_SCHEMA_VERSION:
        raise ParameterError(f"schemaVersion must be {PARAMETERS_SCHEMA_VERSION}.")
    _reject_unknown_keys(document)
    problems: List[str] = []
    values: Dict[KeyPath, Any] = {}
    active = tuple(s.key for s in SECTIONS if _section_present(document, s))
    unpublished = publishes_nowhere(document)
    if unpublished:
        problems.extend(_unpublished_problems(document))
    for item in FIELDS:
        if item.section not in active:
            continue
        where = ".".join(item.path)
        present, raw = _lookup(document, item.path)
        if not present or raw is None:
            if (
                item.required
                and item.default is None
                and not (unpublished and item.path in REQUIRED_TO_PUBLISH)
            ):
                problems.append(f"{where} is required.")
            elif item.default is not None and item.kind != "fixed":
                values[item.path] = item.default
            continue
        try:
            values[item.path] = item.check(raw, where)
        except ParameterError as error:
            problems.append(str(error))
    parameters = PlatformParameters(values, active)
    problems.extend(_cross_field_problems(parameters))
    problems.extend(_lone_environment_problems(parameters))
    if problems:
        raise ParameterError("\n".join(f"- {problem}" for problem in problems))
    return parameters


def _unpublished_problems(document: Mapping[str, Any]) -> List[str]:
    """A deployment with no publishing target names no Ardoq environment: an
    address or a token it gave would be held by nothing, and the target is
    never a fallback for an environment that does not answer."""
    _, environments = _lookup(document, _ENVIRONMENTS_PATH)
    named: List[str] = (
        sorted(str(key) for key in environments if key != COMMENT_KEY)
        if _is_mapping(environments)
        else []
    )
    if not named:
        return []
    return [
        "ardoq.publishTarget is none, so no Ardoq environment exists: leave out "
        "ardoq.environments (" + ", ".join(printable(name) for name in named) + "), or "
        "set ardoq.publishTarget to ardoq."
    ]


def _lone_environment_problems(parameters: PlatformParameters) -> List[str]:
    """Says, of a parameter file that names a lower Ardoq environment and no
    production one, why this script does not build it and how its tenant has to
    be numbered: the engine never masks the unnumbered tenant (ADR 0061)."""
    if parameters.get(("ardoq", "environments", "production", "baseUrl")):
        return []
    lower = [
        (name, priority)
        for name, priority in ENVIRONMENT_PRIORITIES.items()
        if name != "production" and parameters.get(("ardoq", "environments", name, "baseUrl"))
    ]
    if not lower:
        return []
    numbered = " or ".join(
        f"ARDOQ_BASE_URL_{priority} and ARDOQ_API_TOKEN_{priority} ({name})"
        for name, priority in sorted(lower, key=lambda item: item[1])
    )
    return [
        "This script builds a deployment that has a production Ardoq tenant, from which it "
        "reads the workspaces and the types. A deployment of a lower environment alone is "
        f"configured by hand, and its tenant is numbered: {numbered}. Never give it the "
        "unnumbered ARDOQ_BASE_URL and ARDOQ_API_TOKEN, which are priority 4 and are never "
        "masked; the sync refuses to run with environment masking on and no environment "
        "it can mask (Runbook 34)."
    ]


def _cross_field_problems(parameters: PlatformParameters) -> List[str]:
    problems: List[str] = []
    purgeable = parameters.get(("api", "purgeableWorkspaceIds"), [])
    allowed = set(parameters.get(("api", "workspaceIds"), []))
    stray = [ws for ws in purgeable if ws not in allowed]
    if stray:
        problems.append(
            "api.purgeableWorkspaceIds must also be listed in api.workspaceIds: " + ", ".join(stray)
        )
    urls = [
        parameters.get(("ardoq", "environments", name, "baseUrl"))
        for name in ENVIRONMENT_PRIORITIES
        if name in parameters.sections
    ]
    if len(set(urls)) != len(urls):
        problems.append("Each Ardoq environment needs its own baseUrl.")
    problems += _link_type_problems(parameters)
    problems += _workspace_override_problems(parameters)
    problems += _vmware_problems(parameters)
    problems += _servicenow_problems(parameters)
    if parameters.get(("api", "forwardLogs"), False) and not parameters.get(
        ("observability", "cribl", "ingestUrl")
    ):
        problems.append("api.forwardLogs needs observability.cribl.ingestUrl.")
    return problems + _canonical_problems(parameters) + _masking_problems(parameters)


def environment_workspace_routes(parameters: PlatformParameters, name: str) -> Dict[str, str]:
    """Environment ``name``'s own ID for each configured workspace ID that differs, as
    ardoq_sync.config.load_workspace_routes reads the named values back."""
    routes: Dict[str, str] = {}
    for key, _, _ in WORKSPACES:
        configured = parameters.get(("ardoq", "workspaces", key))
        own = parameters.get(("ardoq", "environments", name, "workspaces", key))
        if configured and own and own != configured:
            routes.setdefault(configured, own)
    return routes


def _workspace_override_problems(parameters: PlatformParameters) -> List[str]:
    """The rules ardoq_sync.config.load_workspace_routes enforces at run time, so a
    parameter file that passes here also loads there."""
    problems: List[str] = []
    configured = {
        key: value
        for key, _, _ in WORKSPACES
        if (value := parameters.get(("ardoq", "workspaces", key)))
    }
    logical = set(configured.values())
    for name in ENVIRONMENT_PRIORITIES:
        if name not in parameters.sections:
            continue
        where = f"ardoq.environments.{name}.workspaces"
        resolved: Dict[str, str] = {}
        for key, _, _ in WORKSPACES:
            own = parameters.get(("ardoq", "environments", name, "workspaces", key))
            if own is None:
                continue
            if key not in configured:
                problems.append(
                    f"{where}.{key} is set but ardoq.workspaces.{key} is not; a source "
                    "without its own workspace uses the default workspace's ID."
                )
                continue
            workspace = configured[key]
            if resolved.get(workspace, own) != own:
                problems.append(f"{where} gives workspace {workspace} two different IDs.")
            elif own != workspace and own in logical:
                problems.append(
                    f"{where}.{key} is the ID another workspace in ardoq.workspaces has."
                )
            resolved.setdefault(workspace, own)
        targets = [resolved.get(workspace, workspace) for workspace in logical]
        if len(set(targets)) != len(targets):
            problems.append(f"{where} gives two workspaces one ID; each needs its own.")
    return problems


# Reference types the sync reconciles: links of each that the model no longer declares
# are deleted, so two of them sharing a type would delete each other's links.
_DEDICATED_LINK_TYPES = (
    "repositoryLink",
    "threatLink",
    "architectureRuntimeLink",
    "threatEngineLink",
    "servicenowDiscoveryRuntimeLink",
    "servicenowDogTagAppLink",
    "servicenowDogTagTechProductLink",
    "terraformManagedLink",
    "kubernetesCloudLink",
    "awsIamResourceLink",
    "gcpIdentityResourceLink",
    "ociIdentityResourceLink",
    "designRunningLink",
)


def _link_type_problems(parameters: PlatformParameters) -> List[str]:
    given = [
        (key, parameters.get(("ardoq", "referenceTypes", key))) for key in _DEDICATED_LINK_TYPES
    ]
    values = [value for _, value in given if value is not None]
    if len(set(values)) == len(values):
        return []
    return [
        "ardoq.referenceTypes "
        + ", ".join(key for key, value in given if value is not None)
        + " must each be a different reference type."
    ]


def _servicenow_problems(parameters: PlatformParameters) -> List[str]:
    """The ServiceNow connector needs OAuth client credentials, a token, or a user
    and a password, each pair given whole."""
    if "servicenow" not in parameters.sections:
        return []
    source = (*_SOURCES, "servicenow")
    client, secret = (parameters.get((*source, key)) for key in ("clientId", "clientSecret"))
    user, password = (parameters.get((*source, key)) for key in ("apiUser", "apiPassword"))
    if bool(client) != bool(secret):
        return ["sources.servicenow.clientId and clientSecret must be given together."]
    if bool(user) != bool(password):
        return ["sources.servicenow.apiUser and apiPassword must be given together."]
    if not client and not user and not parameters.get((*source, "apiToken")):
        return [
            "sources.servicenow needs clientId and clientSecret, apiToken, or apiUser "
            "and apiPassword."
        ]
    return []


def _vmware_problems(parameters: PlatformParameters) -> List[str]:
    """The VMware connector reads a vCenter, with a session token or a user and a
    password, or Azure Migrate's discovery of the estate, or both (ADR 0064)."""
    if "vmware" not in parameters.sections:
        return []
    vcenter = parameters.get((*_SOURCES, "vmware", "vcenterUrl"))
    migrate = parameters.get((*_SOURCES, "vmware", "azureMigrateSubscriptionId"))
    token = parameters.get((*_SOURCES, "vmware", "apiToken"))
    user = parameters.get((*_SOURCES, "vmware", "apiUser"))
    password = parameters.get((*_SOURCES, "vmware", "apiPassword"))
    if not vcenter and not migrate:
        return ["sources.vmware needs vcenterUrl, azureMigrateSubscriptionId or both."]
    if bool(user) != bool(password):
        return ["sources.vmware.apiUser and sources.vmware.apiPassword must be given together."]
    if vcenter and not token and not user:
        return ["sources.vmware needs apiToken, or apiUser and apiPassword."]
    return []


def canonical_schemas(parameters: PlatformParameters) -> Dict[str, str]:
    """The five canonical schema names, given or default, by Terraform key."""
    return {
        tf_key: parameters.get(("databricks", "canonical", "schemas", key), default)
        for key, tf_key, default in CANONICAL_SCHEMA_DEFAULTS
    }


def _masking_problems(parameters: PlatformParameters) -> List[str]:
    """The published views are masked with a scope, a key and a group, and with
    the key the sync masks Ardoq with: all four, or none of the first three."""
    names = ("secretScope", "secretKey", "unmaskedGroup")
    held = [name for name in names if parameters.get(("databricks", "readModelMasking", name))]
    if not held:
        return []
    problems: List[str] = []
    if len(held) != len(names):
        problems.append(
            "databricks.readModelMasking needs secretScope, secretKey and unmaskedGroup together."
        )
    if not parameters.get(("governance", "maskingKey")):
        problems.append(
            "databricks.readModelMasking needs governance.maskingKey: the views are masked "
            "with the key the sync masks Ardoq with."
        )
    reserved = {
        parameters.get(("databricks", "secretScope"), "ardoq-sync"),
        parameters.get(("databricks", "canonical", "secretScope")),
    }
    if parameters.get(("databricks", "readModelMasking", "secretScope")) in reserved:
        problems.append(
            "databricks.readModelMasking.secretScope must be a scope of its own: READ on a "
            "scope reads every secret in it."
        )
    return problems


def _volume_id(path: Any) -> str:
    text = str(path or "")
    parts = text.split("/")
    if text.startswith(VOLUMES_PREFIX) and len(parts) >= 5 and all(parts[2:5]):
        return ".".join(parts[2:5])
    return ""


def _canonical_problems(parameters: PlatformParameters) -> List[str]:
    """What Config.load and Terraform would refuse about the canonical model."""
    problems: List[str] = []
    schemas = list(canonical_schemas(parameters).values())
    if len(set(schemas)) != len(schemas):
        problems.append("The five databricks.canonical.schemas must differ.")
    sync_schema = parameters.get(("databricks", "unityCatalog", "schema"))
    if sync_schema in schemas:
        problems.append(
            "No databricks.canonical.schemas entry may be databricks.unityCatalog.schema."
        )
    stage_path = parameters.get(("databricks", "canonical", "stagePath"))
    if stage_path is not None and not _volume_id(stage_path):
        problems.append(
            "databricks.canonical.stagePath must be a Unity Catalog volume path "
            f"({VOLUMES_PREFIX}<catalog>/<schema>/<volume>[/...])."
        )
    if stage_path is not None:
        sync_vol = _volume_id(parameters.get(("databricks", "dbfsBasePath")))
        if sync_vol and _volume_id(stage_path) == sync_vol:
            problems.append(
                "databricks.canonical.stagePath must use a Unity Catalog volume "
                "separate from databricks.dbfsBasePath."
            )
    if not parameters.get(("databricks", "canonical", "jobEnabled"), False):
        return problems
    effective_stage = stage_path or parameters.get(("databricks", "dbfsBasePath"), "")
    stage_vol = _volume_id(effective_stage)
    wheel_vol = _volume_id(parameters.get(("databricks", "wheelPath"), ""))
    if not stage_vol:
        problems.append(
            "databricks.canonical.jobEnabled needs databricks.canonical.stagePath or "
            f"databricks.dbfsBasePath under {VOLUMES_PREFIX}: "
            "the canonical job watches its staging folder."
        )
    elif stage_vol == wheel_vol:
        problems.append(
            "The canonical staging volume must not be databricks.wheelPath's volume: "
            "WRITE_VOLUME on the staging volume would cover the wheel."
        )
    principal = parameters.get(("databricks", "canonical", "servicePrincipalApplicationId"))
    if (
        not principal
        or str(principal).lower()
        == str(parameters.get(("databricks", "servicePrincipalApplicationId"), "")).lower()
    ):
        problems.append(
            "databricks.canonical.jobEnabled needs "
            "databricks.canonical.servicePrincipalApplicationId, a service "
            "principal of the canonical job's own, not the sync's."
        )
    scope = parameters.get(("databricks", "canonical", "secretScope"))
    if not scope or scope == parameters.get(("databricks", "secretScope"), "ardoq-sync"):
        problems.append(
            "databricks.canonical.jobEnabled needs databricks.canonical.secretScope, "
            "a secret scope that is not databricks.secretScope."
        )
    signing = parameters.get(("databricks", "canonical", "signingKeyKey"))
    others = {
        parameters.get(("databricks", "canonical", "clientSecretKey"), "canonical-client-secret"),
        parameters.get(("databricks", "canonical", "criblTokenKey")),
    }
    if not signing or signing in others:
        problems.append(
            "databricks.canonical.jobEnabled needs databricks.canonical.signingKeyKey, the "
            "key of the job's own evidence signing key in its scope, not its client secret "
            "or Cribl token."
        )
    if parameters.get(("observability", "cribl", "ingestUrl")) and not parameters.get(
        ("databricks", "canonical", "criblTokenKey")
    ):
        # Terraform sets the job's Cribl URL and token key together, or neither.
        problems.append(
            "databricks.canonical.jobEnabled with observability.cribl.ingestUrl "
            "needs databricks.canonical.criblTokenKey, the Cribl token's key in "
            "the canonical secret scope."
        )
    return problems
