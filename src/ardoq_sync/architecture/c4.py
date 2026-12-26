"""C4 levels and the declarations of the modular architecture repository.

The repository loader (repository.py) folds every section into one schema
version 2 manifest, so a repository and a single manifest pass the same
validator in connectors/architecture_as_code.py. This module holds the model and
the checks a flat manifest does not make: C4 levels and parent rules, NFRs,
deployment mappings, runtime bindings, pattern bindings, policy exceptions and
interface declarations.

Declaration files are JSON or YAML; YAML is read by yaml_loader.py, which keeps
to what JSON can express, so both formats pass the same closed checks.
"""

import json
import os
import re
import stat
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple, Union

from ardoq_sync.architecture.technology import (
    Technology,
    cpe_product_key,
)
from ardoq_sync.architecture.yaml_loader import StrictYamlError, load_yaml_document
from ardoq_sync.models import TECHNOLOGY_CATALOG_STATUSES, C4Level
from ardoq_sync.source_descriptors import provider_sources
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.text import ASCII_CONTROLS

MAX_DECLARATIONS = 10000
MAX_REFERENCE_TYPE_LENGTH = 256
MAX_SPEC_PATH_LENGTH = 512

ELEMENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
# Free-text labels such as protocols and statuses; no markup or control characters.
LABEL_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+/:()-]{0,63}$")

_CONTEXT = C4Level.CONTEXT.value
_CONTAINER = C4Level.CONTAINER.value
_COMPONENT = C4Level.COMPONENT.value
_CODE = C4Level.CODE.value
_DEPLOYMENT_NODE = C4Level.DEPLOYMENT_NODE.value
_INFRASTRUCTURE_NODE = C4Level.INFRASTRUCTURE_NODE.value

# None means the element may be a root.
_ALLOWED_PARENTS: Dict[str, FrozenSet[Optional[str]]] = {
    _CONTEXT: frozenset({None, _CONTEXT}),
    _CONTAINER: frozenset({None, _CONTEXT}),
    _COMPONENT: frozenset({_CONTAINER}),
    _CODE: frozenset({_COMPONENT}),
    _DEPLOYMENT_NODE: frozenset({None, _DEPLOYMENT_NODE}),
    _INFRASTRUCTURE_NODE: frozenset({None, _DEPLOYMENT_NODE, _INFRASTRUCTURE_NODE}),
}
_DEPLOYABLE_LEVELS = frozenset({_CONTAINER, _COMPONENT})
_RUNTIME_LEVELS = frozenset({_DEPLOYMENT_NODE, _INFRASTRUCTURE_NODE})

_NFR_BOOLEAN_KEYS = frozenset({"multiZone", "encryptionAtRest", "encryptionInTransit", "monitored"})
_NFR_INTEGER_RANGES: Dict[str, Tuple[int, int]] = {
    "tier": (1, 3),
    "rtoMinutes": (0, 525600),
    "rpoMinutes": (0, 525600),
    "backupRetentionDays": (0, 3650),
}

_INTERFACE_KINDS = ("api", "event", "protocol")
_INTERFACE_EXPOSURES = ("internal", "partner", "public")
_TLP_LEVELS = ("CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED")
_INTERFACE_REQUIRED_KEYS = ("id", "elementId", "kind", "exposure", "protocol")
_INTERFACE_KEYS = frozenset({*_INTERFACE_REQUIRED_KEYS, "authentication", "specPath", "tlp"})

CATALOG_STATUSES = ("approved", "deprecated", "prohibited")
# Best to worst, with UNCATALOGUED for a technology the catalogue does not list: an
# element's catalogue status is the worst of its technologies'.
CATALOG_STATUS_ORDER = TECHNOLOGY_CATALOG_STATUSES
CATALOG_KEYS = frozenset({"name", "status", "cpe", "replacement", "owner", "trmp", "notes"})

# GitHub "owner/name": owners are 1-39 letters, digits or hyphens; names up to 100.
_REPOSITORY_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")
MAX_REPOSITORIES_PER_ELEMENT = 20
REFERENCE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$")
MAX_THREAT_MODEL_COMPONENTS = 50

# The providers a manifest may bind a container to (ADR 0066).
RUNTIME_PROVIDERS = tuple(provider_sources())
MAX_RUNTIME_ID_LENGTH = 1024
MAX_RUNTIME_PROPERTIES = 50
# The longest text a runtime binding may expect a property to hold.
MAX_RUNTIME_PROPERTY_CHARS = 256
_RUNTIME_KEYS = frozenset({"provider", "resourceId", "resourceType", "properties"})
_RESOURCE_TYPE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
_PROPERTY_KEY_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_ISO_DATE_PATTERN = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_EXCEPTION_KEYS = frozenset({"rule", "elementId", "reason", "expires", "approvedBy"})
MAX_EXCEPTION_TEXT = 500
# Pattern roles are snake_case, for example "api_gateway".
ROLE_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
MAX_ROLE_BINDINGS = 1000
_IMPLEMENTS_PATTERN_KEYS = frozenset({"id", "roleBindings"})
# A solution is a software system or a container; C4 stays optional, so unlevelled
# elements qualify too.
_SOLUTION_LEVELS = frozenset({None, _CONTEXT, _CONTAINER})

SECTION_CONTEXT = "01-context"
SECTION_CONTAINERS = "02-containers"
SECTION_COMPONENTS = "03-components"
SECTION_DEPLOYMENT = "04-deployment"
SECTION_INFRASTRUCTURE = "05-infrastructure"
SECTION_SECURITY = "06-security"
SECTION_INTERFACES = "07-interfaces"
SECTION_REQUIREMENTS = "08-requirements"
SECTION_DECISIONS = "09-decisions"
SECTION_STANDARDS = "10-standards"
SECTION_POLICIES = "policies"


YAML_SUFFIXES = (".yaml", ".yml")
DECLARATION_SUFFIXES = (".json", *YAML_SUFFIXES)

# The keys a component may carry; anything else, such as a misspelt parentId, is
# refused rather than ignored. The schema version 2 keys are refused in version 1.
COMPONENT_KEYS_V1 = frozenset(
    {"id", "name", "type", "description", "parentId", "fields", "relationships"}
)
COMPONENT_KEYS_V2_ONLY = (
    "technologies",
    "knownVulnerabilities",
    "c4Level",
    "nfr",
    "external",
    "exposure",
    "runtime",
    "repositories",
    "threatModelComponents",
    "implementsPattern",
    # An element's AI governance declaration (ADR 0030).
    "aiGovernance",
    # How often an element's workload must move, and where to (ADR 0033).
    "rotation",
)
ALLOWED_COMPONENT_KEYS = COMPONENT_KEYS_V1 | frozenset(COMPONENT_KEYS_V2_ONLY)
# "flow" says what a relationship carries: the data, how sensitive it is, the
# style, the protocol, how the ends authenticate and what it is for (ADR 0074).
FLOW_KEY = "flow"
RELATIONSHIP_KEYS = frozenset({"target", "typeId", FLOW_KEY})

ReferenceType = Union[int, str]


class C4Error(ValueError):
    """Raised when C4 data or an architecture repository breaks the contract."""


@dataclass(frozen=True)
class DeploymentMapping:
    """A container or component deployed onto a deployment or infrastructure node."""

    element_id: str
    node_id: str
    type_id: Optional[ReferenceType] = None


@dataclass(frozen=True)
class RuntimeBinding:
    """Binds a deployment or infrastructure node to a discovered cloud resource.

    ``resource_id`` is the identifier the provider's connector records: the Cloud
    Control identifier (AWS), the ARM ID (Azure), the asset name (GCP), the OCID, or
    the vCenter identifier such as ``vm-101`` (VMware).
    """

    provider: str
    resource_id: str
    resource_type: Optional[str] = None
    properties: Tuple[Tuple[str, Any], ...] = ()

    @property
    def key(self) -> Tuple[str, str]:
        # Azure ARM IDs are case-insensitive; the others are compared the same way.
        return self.provider, self.resource_id.lower()


@dataclass(frozen=True)
class PatternBinding:
    """A solution's claim to implement a reference pattern: element id -> pattern role."""

    pattern_id: str
    role_bindings: Tuple[Tuple[str, str], ...]

    def roles(self) -> Dict[str, Tuple[str, ...]]:
        """Pattern role -> bound element ids, in element-id order."""
        by_role: Dict[str, List[str]] = {}
        for element_id, role in self.role_bindings:
            by_role.setdefault(role, []).append(element_id)
        return {role: tuple(ids) for role, ids in by_role.items()}


@dataclass(frozen=True)
class PolicyException:
    """A time-boxed waiver of one rule, for one element or for the whole model."""

    rule: str
    reason: str
    expires: date
    approved_by: str
    element_id: Optional[str] = None


@dataclass(frozen=True)
class ArchitectureDocument:
    """A requirement or decision, traced to elements but not published to Ardoq."""

    kind: str
    path: str
    doc_id: Optional[str]
    title: Optional[str]
    status: Optional[str]
    element_ids: Tuple[str, ...] = ()


@dataclass(frozen=True)
class CatalogEntry:
    name: str
    status: str
    path: str
    cpe: Optional[str] = None
    replacement: Optional[str] = None
    owner: Optional[str] = None
    # The Technology Product key (TRMPnnnnn) the CMDB gives this standard, so the
    # canonical model joins the standard to its ServiceNow product (ADR 0024).
    trmp: Optional[str] = None


@dataclass(frozen=True)
class CatalogIndex:
    """A technology catalogue by CPE product and by lower-cased name, built once
    for the many technologies resolved against it. The first entry of each key
    stands, as a scan of the catalogue in its order found it."""

    by_product: Dict[Tuple[str, str, str], CatalogEntry]
    by_name: Dict[str, CatalogEntry]

    @classmethod
    def of(cls, catalog: Iterable[CatalogEntry]) -> "CatalogIndex":
        by_product: Dict[Tuple[str, str, str], CatalogEntry] = {}
        by_name: Dict[str, CatalogEntry] = {}
        for entry in catalog:
            key = cpe_product_key(entry.cpe) if entry.cpe else None
            if key is not None:
                by_product.setdefault(key, entry)
            by_name.setdefault(entry.name.lower(), entry)
        return cls(by_product, by_name)


def catalog_entry_for(
    catalog: Union[Sequence[CatalogEntry], CatalogIndex], technology: Technology
) -> Optional[CatalogEntry]:
    """The catalogue entry a declared technology is: by CPE product, or by name when
    neither declares a conflicting CPE. A caller that resolves many technologies
    passes a ``CatalogIndex``: a list is indexed again for each call."""
    index = catalog if isinstance(catalog, CatalogIndex) else CatalogIndex.of(catalog)
    key = technology.cpe_product_key
    if key is not None:
        by_product = index.by_product.get(key)
        if by_product is not None:
            return by_product
    name = technology.name.lower()
    by_name = index.by_name.get(name)
    if by_name is not None and key is not None:
        if by_name.cpe is not None:
            return None
        slug_name = re.sub(r"[^a-z0-9]+", "_", name).strip("_")
        _part, vendor, product = key
        if slug_name and slug_name not in (
            re.sub(r"[^a-z0-9]+", "_", vendor).strip("_"),
            re.sub(r"[^a-z0-9]+", "_", product).strip("_"),
        ):
            return None
    return by_name


def worst_catalog_status(statuses: Iterable[str]) -> Optional[str]:
    """The worst of ``statuses`` in CATALOG_STATUS_ORDER, or None when there are none."""
    ranked = [CATALOG_STATUS_ORDER.index(status) for status in statuses]
    return CATALOG_STATUS_ORDER[max(ranked)] if ranked else None


@dataclass(frozen=True)
class PolicyDefinition:
    """A declared policy; the policy engine validates and evaluates ``rule``."""

    policy_id: str
    description: str
    path: str
    rule: Dict[str, Any] = field(default_factory=dict[str, Any])


@dataclass
class ArchitectureRepository:
    root: str
    manifest: Dict[str, Any]
    element_files: Dict[str, str] = field(default_factory=dict[str, str])
    requirements: List[ArchitectureDocument] = field(default_factory=list[ArchitectureDocument])
    decisions: List[ArchitectureDocument] = field(default_factory=list[ArchitectureDocument])
    technology_catalog: List[CatalogEntry] = field(default_factory=list[CatalogEntry])
    policies: List[PolicyDefinition] = field(default_factory=list[PolicyDefinition])


def reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise C4Error(f"Duplicate JSON object key {key!r}.")
        result[key] = value
    return result


def parse_document(text: str, where: str, yaml_format: bool) -> Any:
    """A decoded JSON document, or a YAML one read by the strict loader; raises
    C4Error naming ``where``."""
    if yaml_format:
        try:
            return load_yaml_document(text)
        except StrictYamlError as error:
            raise C4Error(f"{where} is not valid architecture YAML: {error}") from error
    try:
        return json.loads(text, object_pairs_hook=reject_duplicate_json_keys)
    except (json.JSONDecodeError, RecursionError) as error:
        raise C4Error(f"{where} is not valid JSON: {error}") from error
    except C4Error as error:
        raise C4Error(f"{where}: {error}") from error


def is_yaml_path(path: str) -> bool:
    return path.endswith(YAML_SUFFIXES)


def closed_object(
    record: Any, allowed: FrozenSet[str], where: str, hint: str = ""
) -> Dict[str, Any]:
    """``record`` as an object with no key outside ``allowed``; ``hint`` ends the
    message for an unknown key."""
    if not is_json_object(record):
        raise C4Error(f"{where} must be an object.")
    unknown = set(record) - allowed
    if unknown:
        raise C4Error(
            f"{where} has unsupported keys: {sorted(unknown)}; expected {sorted(allowed)}." + hint
        )
    return record


def unsupported_keys(record: Dict[str, Any], allowed: FrozenSet[str], where: str) -> None:
    """Raises C4Error naming ``where`` and the allowed keys when ``record`` has others."""
    closed_object(record, allowed, where)


def is_reference_type(value: Any) -> bool:
    """An Ardoq reference type: a numeric ID or a non-blank label."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return False
    text = str(value)
    return bool(text.strip()) and len(text) <= MAX_REFERENCE_TYPE_LENGTH


def parse_c4_level(raw: Any, context: str) -> str:
    levels = [level.value for level in C4Level]
    if not isinstance(raw, str) or raw not in levels:
        raise C4Error(f"{context}.c4Level must be one of {levels}.")
    return raw


def validate_c4_hierarchy(records: Iterable[Dict[str, Any]], levels: Dict[str, str]) -> None:
    """Checks each C4 element's parent level; parents are known to exist and cycles are
    caught when depths are computed, so one pass without recursion is enough."""
    for record in records:
        level = levels.get(record["id"])
        if level is None:
            continue
        parent_id = record.get("parentId") or None
        parent_level = levels.get(parent_id) if parent_id else None
        if parent_id and parent_level is None:
            raise C4Error(
                f"C4 element {record['id']!r} has parent {parent_id!r}, which declares no c4Level."
            )
        allowed = _ALLOWED_PARENTS[level]
        if parent_level not in allowed:
            expected = sorted("no parent" if p is None else p for p in allowed)
            actual = parent_level or "no parent"
            raise C4Error(
                f"{level} {record['id']!r} cannot have {actual}; expected {' or '.join(expected)}."
            )


def parse_nfr(raw: Any, context: str) -> Dict[str, Any]:
    if not is_json_object(raw):
        raise C4Error(f"{context}.nfr must be an object.")
    unknown = set(raw) - _NFR_BOOLEAN_KEYS - set(_NFR_INTEGER_RANGES)
    if unknown:
        raise C4Error(f"{context}.nfr has unsupported keys: {sorted(unknown)}.")
    for key, value in raw.items():
        if key in _NFR_BOOLEAN_KEYS:
            if type(value) is not bool:
                raise C4Error(f"{context}.nfr.{key} must be true or false.")
            continue
        low, high = _NFR_INTEGER_RANGES[key]
        if type(value) is not int or not low <= value <= high:
            raise C4Error(f"{context}.nfr.{key} must be an integer from {low} to {high}.")
    return dict(raw)


def parse_exposure(raw: Any, context: str) -> str:
    if raw not in _INTERFACE_EXPOSURES:
        raise C4Error(f"{context}.exposure must be one of {list(_INTERFACE_EXPOSURES)}.")
    return str(raw)


def parse_implements_pattern(
    raw: Any, level: Optional[str], element_ids: Set[str], context: str
) -> PatternBinding:
    """``implementsPattern: {"id", "roleBindings": {elementId: role}}`` on a solution.

    Whether the pattern and its roles exist is checked once patterns are loaded;
    here the shape, the identifiers and the bound elements are.
    """
    if level not in _SOLUTION_LEVELS:
        raise C4Error(
            f"{context}.implementsPattern is only allowed on a Context or Container element."
        )
    record = closed_object(raw, _IMPLEMENTS_PATTERN_KEYS, f"{context}.implementsPattern")
    pattern_id = record.get("id")
    if not isinstance(pattern_id, str) or not ELEMENT_ID_PATTERN.fullmatch(pattern_id):
        raise C4Error(f"{context}.implementsPattern.id is not a valid pattern identifier.")
    bindings = record.get("roleBindings")
    if not is_json_object(bindings) or not bindings or len(bindings) > MAX_ROLE_BINDINGS:
        raise C4Error(
            f"{context}.implementsPattern.roleBindings must be an object of 1-"
            f"{MAX_ROLE_BINDINGS} elementId: role entries."
        )
    for element_id, role in bindings.items():
        if not ELEMENT_ID_PATTERN.fullmatch(element_id) or element_id not in element_ids:
            raise C4Error(
                f"{context}.implementsPattern.roleBindings names unknown element {element_id!r}."
            )
        if not isinstance(role, str) or not ROLE_ID_PATTERN.fullmatch(role):
            raise C4Error(
                f"{context}.implementsPattern.roleBindings.{element_id} must be a "
                "snake_case role name."
            )
    return PatternBinding(pattern_id=pattern_id, role_bindings=tuple(sorted(bindings.items())))


def parse_repositories(raw: Any, context: str) -> Tuple[str, ...]:
    """GitHub repositories that implement an element, as "owner/name"."""
    if not is_json_array(raw) or not raw or len(raw) > MAX_REPOSITORIES_PER_ELEMENT:
        raise C4Error(
            f"{context}.repositories must be a list of 1-{MAX_REPOSITORIES_PER_ELEMENT} "
            '"owner/name" entries.'
        )
    for index, value in enumerate(raw):
        if not isinstance(value, str) or not _REPOSITORY_PATTERN.fullmatch(value):
            raise C4Error(f'{context}.repositories[{index}] must look like "owner/name".')
    if len({value.lower() for value in raw}) != len(raw):
        raise C4Error(f"{context}.repositories contains duplicates.")
    return tuple(raw)


def parse_threat_model_components(raw: Any, context: str) -> Tuple[Tuple[str, str], ...]:
    """IriusRisk components that model an element, as (project, component) referenceIds."""
    if not is_json_array(raw) or not raw or len(raw) > MAX_THREAT_MODEL_COMPONENTS:
        raise C4Error(
            f"{context}.threatModelComponents must be a list of 1-"
            f"{MAX_THREAT_MODEL_COMPONENTS} entries."
        )
    references: List[Tuple[str, str]] = []
    for index, entry in enumerate(raw):
        where = f"{context}.threatModelComponents[{index}]"
        if not is_json_object(entry) or set(entry) != {"project", "component"}:
            raise C4Error(f"{where} must be an object with exactly project and component.")
        for key in ("project", "component"):
            if not isinstance(entry[key], str) or not REFERENCE_ID_PATTERN.fullmatch(entry[key]):
                raise C4Error(f"{where}.{key} must be an IriusRisk referenceId.")
        references.append((entry["project"], entry["component"]))
    if len(set(references)) != len(references):
        raise C4Error(f"{context}.threatModelComponents contains duplicates.")
    return tuple(references)


def parse_runtime(raw: Any, level: Optional[str], context: str) -> RuntimeBinding:
    if level not in _RUNTIME_LEVELS:
        raise C4Error(f"{context}.runtime is only allowed on DeploymentNode or InfrastructureNode.")
    record = closed_object(raw, _RUNTIME_KEYS, f"{context}.runtime")
    provider = record.get("provider")
    if provider not in RUNTIME_PROVIDERS:
        raise C4Error(f"{context}.runtime.provider must be one of {list(RUNTIME_PROVIDERS)}.")
    resource_id = record.get("resourceId")
    if (
        not isinstance(resource_id, str)
        or not resource_id.strip()
        or len(resource_id) > MAX_RUNTIME_ID_LENGTH
        or ASCII_CONTROLS.search(resource_id)
    ):
        raise C4Error(
            f"{context}.runtime.resourceId must be 1-{MAX_RUNTIME_ID_LENGTH} printable characters."
        )
    resource_type = record.get("resourceType")
    if resource_type is not None and (
        not isinstance(resource_type, str) or not _RESOURCE_TYPE_PATTERN.fullmatch(resource_type)
    ):
        raise C4Error(f"{context}.runtime.resourceType is not a valid resource type.")
    properties = record.get("properties", {})
    if not is_json_object(properties) or len(properties) > MAX_RUNTIME_PROPERTIES:
        raise C4Error(
            f"{context}.runtime.properties must be an object of at most "
            f"{MAX_RUNTIME_PROPERTIES} entries."
        )
    for key, value in properties.items():
        if not _PROPERTY_KEY_PATTERN.fullmatch(key):
            raise C4Error(f"{context}.runtime.properties key {key!r} is not a valid name.")
        if not isinstance(value, (str, bool, int, float)) or (
            isinstance(value, str) and len(value) > MAX_RUNTIME_PROPERTY_CHARS
        ):
            raise C4Error(
                f"{context}.runtime.properties.{key} must be a string of at most "
                f"{MAX_RUNTIME_PROPERTY_CHARS} characters, a number or a boolean."
            )
    return RuntimeBinding(
        provider=provider,
        resource_id=resource_id,
        resource_type=resource_type,
        properties=tuple(sorted(properties.items())),
    )


def parse_policy_exceptions(raw: Any, element_ids: Set[str]) -> List[PolicyException]:
    """Parses waivers. Expired ones are kept: the policy engine reports them as failures."""
    if not is_json_array(raw) or len(raw) > MAX_DECLARATIONS:
        raise C4Error(f"policyExceptions must be a list of at most {MAX_DECLARATIONS} entries.")
    exceptions: List[PolicyException] = []
    for index, entry in enumerate(raw):
        where = f"policyExceptions[{index}]"
        entry = closed_object(entry, _EXCEPTION_KEYS, where)
        rule = entry.get("rule")
        if not isinstance(rule, str) or not ELEMENT_ID_PATTERN.fullmatch(rule):
            raise C4Error(f"{where}.rule must name a policy rule.")
        element_id = entry.get("elementId")
        if element_id is not None:
            element_id = _declared_element(element_id, element_ids, f"{where}.elementId")
        for key in ("reason", "approvedBy"):
            value = entry.get(key)
            if not isinstance(value, str) or not value.strip() or len(value) > MAX_EXCEPTION_TEXT:
                raise C4Error(
                    f"{where}.{key} must be a non-empty string of at most "
                    f"{MAX_EXCEPTION_TEXT} characters."
                )
        expires_raw = entry.get("expires")
        if not isinstance(expires_raw, str) or not _ISO_DATE_PATTERN.fullmatch(expires_raw):
            raise C4Error(f"{where}.expires must be a date in YYYY-MM-DD form.")
        try:
            expires = date.fromisoformat(expires_raw)
        except ValueError as error:
            raise C4Error(f"{where}.expires is not a valid date.") from error
        exceptions.append(
            PolicyException(
                rule=rule,
                reason=entry["reason"],
                expires=expires,
                approved_by=entry["approvedBy"],
                element_id=element_id,
            )
        )
    return exceptions


def parse_deployments(
    raw: Any, levels: Dict[str, str], element_ids: Set[str]
) -> List[DeploymentMapping]:
    if not is_json_array(raw) or len(raw) > MAX_DECLARATIONS:
        raise C4Error(f"deployments must be a list of at most {MAX_DECLARATIONS} entries.")
    mappings: List[DeploymentMapping] = []
    seen: Set[Tuple[str, str]] = set()
    for index, entry in enumerate(raw):
        where = f"deployments[{index}]"
        entry = closed_object(entry, frozenset({"elementId", "nodeId", "typeId"}), where)
        element_id = _declared_element(entry.get("elementId"), element_ids, f"{where}.elementId")
        node_id = _declared_element(entry.get("nodeId"), element_ids, f"{where}.nodeId")
        if levels.get(element_id) not in _DEPLOYABLE_LEVELS:
            raise C4Error(f"{where}.elementId {element_id!r} must be a Container or Component.")
        if levels.get(node_id) not in _RUNTIME_LEVELS:
            raise C4Error(
                f"{where}.nodeId {node_id!r} must be a DeploymentNode or InfrastructureNode."
            )
        type_id = entry.get("typeId")
        if type_id is not None and not is_reference_type(type_id):
            raise C4Error(
                f"{where}.typeId must be an Ardoq reference type of at most "
                f"{MAX_REFERENCE_TYPE_LENGTH} characters."
            )
        if (element_id, node_id) in seen:
            raise C4Error(f"{where} duplicates the mapping {element_id!r} -> {node_id!r}.")
        seen.add((element_id, node_id))
        mappings.append(DeploymentMapping(element_id, node_id, type_id))
    return mappings


def _declared_element(value: Any, element_ids: Set[str], where: str) -> str:
    if not isinstance(value, str) or value not in element_ids:
        raise C4Error(f"{where} must name a declared element.")
    return value


def check_relative_path(value: Any, context: str) -> str:
    """Syntactic check only; verify_spec_paths resolves the path against a base directory."""
    if (
        not isinstance(value, str)
        or not value
        or len(value) > MAX_SPEC_PATH_LENGTH
        or "\\" in value
        or "\x00" in value
        or value.startswith("/")
        or any(part in ("", ".", "..") for part in value.split("/"))
    ):
        raise C4Error(
            f"{context} must be a relative path of at most {MAX_SPEC_PATH_LENGTH} "
            "characters using '/' separators, without '.', '..' or empty segments."
        )
    return value


def parse_interfaces(raw: Any, element_ids: Set[str]) -> Dict[str, List[Dict[str, str]]]:
    """Returns validated interface declarations grouped by element ID."""
    if not is_json_array(raw) or len(raw) > MAX_DECLARATIONS:
        raise C4Error(f"interfaces must be a list of at most {MAX_DECLARATIONS} entries.")
    by_element: Dict[str, List[Dict[str, str]]] = {}
    seen_ids: Set[str] = set()
    for index, entry in enumerate(raw):
        where = f"interfaces[{index}]"
        entry = closed_object(entry, _INTERFACE_KEYS, where)
        for key in _INTERFACE_REQUIRED_KEYS:
            if not isinstance(entry.get(key), str):
                raise C4Error(f"{where}.{key} must be a string.")
        interface_id = entry["id"]
        if not ELEMENT_ID_PATTERN.fullmatch(interface_id):
            raise C4Error(f"{where}.id {interface_id!r} is not a valid identifier.")
        if interface_id in seen_ids:
            raise C4Error(f"Duplicate interface id {interface_id!r}.")
        seen_ids.add(interface_id)
        if entry["elementId"] not in element_ids:
            raise C4Error(f"{where}.elementId must name a declared element.")
        if entry["kind"] not in _INTERFACE_KINDS:
            raise C4Error(f"{where}.kind must be one of {list(_INTERFACE_KINDS)}.")
        if entry["exposure"] not in _INTERFACE_EXPOSURES:
            raise C4Error(f"{where}.exposure must be one of {list(_INTERFACE_EXPOSURES)}.")
        for key in ("protocol", "authentication"):
            if key in entry and (
                not isinstance(entry[key], str) or not LABEL_PATTERN.fullmatch(entry[key])
            ):
                raise C4Error(f"{where}.{key} must be a short label of letters and digits.")
        if "tlp" in entry and entry["tlp"] not in _TLP_LEVELS:
            raise C4Error(f"{where}.tlp must be one of {list(_TLP_LEVELS)}.")
        if "specPath" in entry:
            check_relative_path(entry["specPath"], f"{where}.specPath")
        by_element.setdefault(entry["elementId"], []).append(dict(entry))
    return by_element


def refuse_symlink_path(path: str, where: str) -> None:
    """Raises C4Error if ``path`` is a symlink, or, when it is relative, passes
    through one. What lies above the path the caller was given is the caller's
    environment (a checkout under a linked folder, a linked temporary directory)
    and is not checked; what lies below it is checked by the readers."""
    normalised = os.path.normpath(path)
    current = normalised
    while current and current != os.curdir:
        if os.path.islink(current):
            raise C4Error(f"{where} is or passes through a symlink; symlinks are refused.")
        if os.path.isabs(normalised):
            break
        current = os.path.dirname(current)


def contained_file_path(
    base_dir: str, relative: str, where: str, kind: str = "architecture"
) -> str:
    """Resolves ``relative`` inside ``base_dir`` refusing every symlink segment, and
    returns the real path of the regular file."""
    check_relative_path(relative, where)
    base = os.path.realpath(base_dir)
    current = base
    for part in relative.split("/"):
        current = os.path.join(current, part)
        if os.path.islink(current):
            raise C4Error(
                f"{where} {relative!r} passes through a symlink and is not a file inside the "
                f"{kind} source."
            )
    real = os.path.realpath(current)
    try:
        is_regular = stat.S_ISREG(os.lstat(real).st_mode)
    except OSError:
        is_regular = False
    if os.path.commonpath([base, real]) != base or not is_regular:
        raise C4Error(f"{where} {relative!r} is not a file inside the {kind} source.")
    return real


def verify_spec_paths(interfaces: Dict[str, List[Dict[str, str]]], base_dir: str) -> None:
    """Every specPath must resolve, through no symlink, to a file inside base_dir."""
    for declarations in interfaces.values():
        for declaration in declarations:
            spec_path = declaration.get("specPath")
            if spec_path is None:
                continue
            contained_file_path(
                base_dir,
                spec_path,
                f"Interface {declaration['id']!r} specPath",
            )
