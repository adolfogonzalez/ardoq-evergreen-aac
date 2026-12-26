"""Offline architecture manifest and bundle parser.

Validates schema version 1 and 2 JSON/YAML manifests, modular C4 architecture
repositories, and FINOS CALM 1.2/1.3 documents and bundles into a single
``ParsedManifest`` value without importing engine settings, secret sources or
connector transports.
"""

import logging
import os
import stat
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ardoq_sync.architecture import calm_loader
from ardoq_sync.architecture.ai_governance import (
    COMPONENT_KEY,
    GROUNDED_ON_KEY,
    AiGovernance,
    check_declared_fields,
    parse_ai_governance,
)
from ardoq_sync.architecture.c4 import (
    ALLOWED_COMPONENT_KEYS,
    COMPONENT_KEYS_V2_ONLY,
    ELEMENT_ID_PATTERN,
    FLOW_KEY,
    MAX_REFERENCE_TYPE_LENGTH,
    RELATIONSHIP_KEYS,
    ArchitectureRepository,
    C4Error,
    CatalogEntry,
    CatalogIndex,
    DeploymentMapping,
    PatternBinding,
    PolicyException,
    RuntimeBinding,
    catalog_entry_for,
    is_reference_type,
    is_yaml_path,
    parse_c4_level,
    parse_deployments,
    parse_document,
    parse_exposure,
    parse_implements_pattern,
    parse_interfaces,
    parse_nfr,
    parse_policy_exceptions,
    parse_repositories,
    parse_runtime,
    parse_threat_model_components,
    refuse_symlink_path,
    validate_c4_hierarchy,
    verify_spec_paths,
    worst_catalog_status,
)
from ardoq_sync.architecture.calm_model import CalmModel
from ardoq_sync.architecture.calm_projection import FLOWS_TO, USES
from ardoq_sync.architecture.policy_config import PolicyReport
from ardoq_sync.architecture.repository import load_repository
from ardoq_sync.architecture.risk import Risk, RiskError, RiskPolicyViolation, parse_risks
from ardoq_sync.architecture.rotation_policy import Rotation, parse_rotations
from ardoq_sync.architecture.technology import (
    Technology,
    TechnologyError,
    parse_cve_ids,
    parse_technologies,
)
from ardoq_sync.data_flows.rules import FlowRulesError, flow_block
from ardoq_sync.default_registries import POSTURE_ATTRIBUTES, UNSETTLED_POSTURE_FIELDS
from ardoq_sync.models import (
    ELEMENT_NODE_ID_PREFIX,
    MAX_HIERARCHY_DEPTH,
    UNCATALOGUED,
)
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

logger = logging.getLogger(__name__)

MAX_MANIFEST_BYTES = 5 * 1024 * 1024
MAX_COMPONENTS = 10000

SUPPORTED_SCHEMA_VERSIONS = (1, 2)
_V2_COMPONENT_KEYS = COMPONENT_KEYS_V2_ONLY
_V2_MANIFEST_KEYS = ("risks", "deployments", "interfaces", "policyExceptions")
_MANIFEST_KEYS = frozenset({"schemaVersion", "components", *_V2_MANIFEST_KEYS})

NODE_ID_PREFIX = ELEMENT_NODE_ID_PREFIX
RISK_REGISTER_NODE_ID = f"{NODE_ID_PREFIX}risk-register"
RISK_REGISTER_NAME = "Risk Register"
TECHNOLOGY_CATALOGUE_NAME = "Technology Catalogue"
EXCEPTION_HORIZON = timedelta(days=30)
# The connector publishes the risk register and each risk as nodes whose IDs share
# the element namespace; pattern and technology nodes carry a digest and cannot
# collide with an element ID.
RISK_REGISTER_ELEMENT_ID = "risk-register"
RISK_ELEMENT_ID_PREFIX = "risk-"


class ArchitectureManifestError(ValueError):
    """Raised when an architecture manifest does not satisfy the supported contract."""


@dataclass
class ParsedManifest:
    """A validated manifest: component records plus the schema version 2 extensions."""

    schema_version: int
    records: List[Dict[str, Any]]
    technologies: Dict[str, List[Technology]] = field(default_factory=dict[str, List[Technology]])
    known_vulnerabilities: Dict[str, List[str]] = field(default_factory=dict[str, List[str]])
    risks: List[Risk] = field(default_factory=list[Risk])
    c4_levels: Dict[str, str] = field(default_factory=dict[str, str])
    nfr: Dict[str, Dict[str, Any]] = field(default_factory=dict[str, Dict[str, Any]])
    interfaces: Dict[str, List[Dict[str, str]]] = field(
        default_factory=dict[str, List[Dict[str, str]]]
    )
    deployments: List[DeploymentMapping] = field(default_factory=list[DeploymentMapping])
    external: Set[str] = field(default_factory=set[str])
    exposures: Dict[str, str] = field(default_factory=dict[str, str])
    runtime: Dict[str, RuntimeBinding] = field(default_factory=dict[str, RuntimeBinding])
    # Solution element id -> the pattern it claims to implement.
    pattern_bindings: Dict[str, PatternBinding] = field(default_factory=dict[str, PatternBinding])
    repositories: Dict[str, Tuple[str, ...]] = field(default_factory=dict[str, Tuple[str, ...]])
    threat_model_components: Dict[str, Tuple[Tuple[str, str], ...]] = field(
        default_factory=dict[str, Tuple[Tuple[str, str], ...]]
    )
    policy_exceptions: List[PolicyException] = field(default_factory=list[PolicyException])
    # Element id -> its AI governance declaration (ADR 0030).
    ai_governance: Dict[str, AiGovernance] = field(default_factory=dict[str, AiGovernance])
    # Element id -> how often its workload must move, and where to (ADR 0033).
    rotation: Dict[str, Rotation] = field(default_factory=dict[str, Rotation])
    # Set in repository mode: requirements, decisions, catalogue and policies.
    repository: Optional[ArchitectureRepository] = None
    calm: Optional[CalmModel] = None  # Set for a FINOS CALM document or bundle.


def component_node_id(component_id: str) -> str:
    return f"{NODE_ID_PREFIX}{component_id}"


def declared_fields(
    fields: Dict[str, Any],
    governance: Optional[AiGovernance] = None,
    external: bool = False,
    rotation: Optional[Rotation] = None,
) -> Dict[str, Any]:
    """An element's declared fields, with its dog-tag normalised as every source's
    is, and what its AI governance and rotation declarations set."""
    extra = dict(fields)
    if governance is not None:
        extra.update(governance.fields(external))
    if rotation is not None:
        extra.update(rotation.fields())
    stamp_dog_tag_fields(extra, fields)
    return extra


def canonical_bindings(parsed: ParsedManifest) -> Dict[str, Dict[str, Any]]:
    """Each element's runtime binding and declared links, by its tree node ID, in the
    shape the canonical model's match keys read."""
    bindings: Dict[str, Dict[str, Any]] = {}
    for mapping in parsed.deployments:
        bindings.setdefault(component_node_id(mapping.element_id), {}).setdefault(
            "deployedOn", []
        ).append(component_node_id(mapping.node_id))
    for element_id, binding in parsed.runtime.items():
        bindings.setdefault(component_node_id(element_id), {})["runtime"] = {
            "provider": binding.provider,
            "resourceId": binding.resource_id,
        }
    for element_id, repositories in parsed.repositories.items():
        bindings.setdefault(component_node_id(element_id), {})["repositories"] = list(repositories)
    for element_id, references in parsed.threat_model_components.items():
        bindings.setdefault(component_node_id(element_id), {})["threatModelComponents"] = [
            {"project": project, "component": component} for project, component in references
        ]
    for element_id, governance in parsed.ai_governance.items():
        if governance.grounding_datasets:
            bindings.setdefault(component_node_id(element_id), {})[GROUNDED_ON_KEY] = [
                component_node_id(dataset) for dataset in governance.grounding_datasets
            ]
    return bindings


def technology_catalog(parsed: ParsedManifest) -> List[CatalogEntry]:
    """The repository's 10-standards/ catalogue; a manifest file has none."""
    return list(parsed.repository.technology_catalog) if parsed.repository else []


def catalogue_usage(parsed: ParsedManifest) -> Dict[str, Tuple[str, List[str]]]:
    """Element ID -> (its catalogue status, the catalogue entries its technologies are),
    for each element that declares technologies, when the repository has a catalogue."""
    catalog = technology_catalog(parsed)
    if not catalog:
        return {}
    usage: Dict[str, Tuple[str, List[str]]] = {}
    index = CatalogIndex.of(catalog)
    for element_id, technologies in parsed.technologies.items():
        if not technologies:
            continue
        entries = [catalog_entry_for(index, technology) for technology in technologies]
        status = worst_catalog_status(
            entry.status if entry is not None else UNCATALOGUED for entry in entries
        )
        names = sorted({entry.name for entry in entries if entry is not None})
        if status is not None:
            usage[element_id] = (status, names)
    return usage


def element_policy_findings(report: PolicyReport) -> Dict[str, List[str]]:
    """Element ID -> its findings no exception waived, each "<severity> <rule>:
    <message>", in the order the policy engine reported them."""
    findings: Dict[str, List[str]] = {}
    for violation in report.violations:
        if violation.element_id:
            findings.setdefault(violation.element_id, []).append(
                f"{violation.severity} {violation.rule}: {violation.message}"
            )
    return findings


def risk_policy_summary(parsed: ParsedManifest, today: date) -> Dict[str, int]:
    """Elevated risks, and risk or policy exceptions that expire within 30 days."""
    horizon = today + EXCEPTION_HORIZON
    expiries = [risk.exception.expires for risk in parsed.risks if risk.exception]
    expiries += [exception.expires for exception in parsed.policy_exceptions]
    return {
        "elevated": sum(1 for risk in parsed.risks if risk.is_elevated),
        "exceptionsExpiring30d": sum(1 for expires in expiries if today <= expires <= horizon),
    }


def component_depths(records: List[Dict[str, Any]]) -> Dict[str, int]:
    """Component ID -> hierarchy depth, rejecting parent cycles and excess depth."""
    by_id = {record["id"]: record for record in records}
    depths: Dict[str, int] = {}

    for component_id in by_id:
        if component_id in depths:
            continue
        path: List[str] = []
        path_ids: Set[str] = set()
        current_id = component_id

        while current_id not in depths:
            if current_id in path_ids:
                raise ArchitectureManifestError(
                    f"Parent hierarchy contains a cycle at component {current_id!r}."
                )
            path.append(current_id)
            path_ids.add(current_id)
            parent_id = by_id[current_id].get("parentId")
            if not parent_id:
                break
            current_id = parent_id

        for path_id in reversed(path):
            parent_id = by_id[path_id].get("parentId")
            depth = depths[parent_id] + 1 if parent_id else 0
            if depth > MAX_HIERARCHY_DEPTH:
                raise ArchitectureManifestError(
                    f"Parent hierarchy exceeds the {MAX_HIERARCHY_DEPTH}-level limit."
                )
            depths[path_id] = depth
    return depths


def validate_manifest_structure(manifest: Any) -> ParsedManifest:
    """Validates top-level manifest keys, component shapes, references and depths."""
    if (
        not is_json_object(manifest)
        or type(manifest.get("schemaVersion")) is not int
        or manifest["schemaVersion"] not in SUPPORTED_SCHEMA_VERSIONS
    ):
        raise ArchitectureManifestError(
            "Manifest must be an object with schemaVersion: 1 or schemaVersion: 2."
        )
    schema_version = manifest["schemaVersion"]
    if schema_version == 1:
        v2_keys = [key for key in _V2_MANIFEST_KEYS if key in manifest]
        if v2_keys:
            raise ArchitectureManifestError(f"{v2_keys} require schemaVersion: 2.")
    unknown_keys = set(manifest) - _MANIFEST_KEYS
    if unknown_keys:
        raise ArchitectureManifestError(
            f"Manifest has unsupported keys: {sorted(unknown_keys)}; "
            f"expected {sorted(_MANIFEST_KEYS)}."
        )
    records = manifest.get("components")
    if not is_json_array(records) or len(records) > MAX_COMPONENTS:
        raise ArchitectureManifestError(
            f"components must be a list of at most {MAX_COMPONENTS} entries."
        )

    by_id: Dict[str, Dict[str, Any]] = {}
    for index, record in enumerate(records):
        if not is_json_object(record):
            raise ArchitectureManifestError(f"components[{index}] must be an object.")
        for key in ("id", "name", "type"):
            value = record.get(key)
            if not isinstance(value, str) or not value.strip():
                raise ArchitectureManifestError(
                    f"components[{index}].{key} must be a non-empty string."
                )
        component_id = record["id"]
        if not ELEMENT_ID_PATTERN.fullmatch(component_id):
            raise ArchitectureManifestError(
                f"Invalid component id {component_id!r}; use up to 100 letters, "
                "digits, dots, underscores, or hyphens."
            )
        if component_id == RISK_REGISTER_ELEMENT_ID:
            raise ArchitectureManifestError(
                f"Component id {component_id!r} is the ID of the risk register's node."
            )
        if component_id in by_id:
            raise ArchitectureManifestError(f"Duplicate component id {component_id!r}.")
        if "description" in record and not isinstance(record["description"], str):
            raise ArchitectureManifestError(f"components[{index}].description must be a string.")
        if "fields" in record and not is_json_object(record["fields"]):
            raise ArchitectureManifestError(f"components[{index}].fields must be an object.")
        computed = sorted(
            set(record.get("fields") or {}) & {*POSTURE_ATTRIBUTES, UNSETTLED_POSTURE_FIELDS}
        )
        if computed:
            raise ArchitectureManifestError(
                f"components[{index}].fields sets {computed}, which the sync computes (ADR 0031)."
            )
        if (
            "parentId" in record
            and record["parentId"] is not None
            and not isinstance(record["parentId"], str)
        ):
            raise ArchitectureManifestError(f"components[{index}].parentId must be a string.")
        if "parentId" in record and record["parentId"] == "":
            raise ArchitectureManifestError(f"components[{index}].parentId cannot be empty.")
        if schema_version == 1:
            v2_keys = [key for key in _V2_COMPONENT_KEYS if key in record]
            if v2_keys:
                raise ArchitectureManifestError(
                    f"components[{index}] uses {v2_keys}, which require schemaVersion: 2."
                )
        unknown = set(record) - ALLOWED_COMPONENT_KEYS
        if unknown:
            raise ArchitectureManifestError(
                f"components[{index}] has unsupported keys: {sorted(unknown)}; "
                f"expected {sorted(ALLOWED_COMPONENT_KEYS)}."
            )
        relationships = record.get("relationships", [])
        if not is_json_array(relationships):
            raise ArchitectureManifestError(f"components[{index}].relationships must be a list.")
        by_id[component_id] = record

    for record in records:
        parent_id = record.get("parentId")
        if parent_id and parent_id not in by_id:
            raise ArchitectureManifestError(
                f"Component {record['id']!r} has unknown parentId {parent_id!r}."
            )
        declared: Set[Tuple[str, str]] = set()
        for relationship in record.get("relationships", []):
            if not is_json_object(relationship):
                raise ArchitectureManifestError(
                    f"Relationships on {record['id']!r} must be objects."
                )
            unknown = set(relationship) - RELATIONSHIP_KEYS
            if unknown:
                raise ArchitectureManifestError(
                    f"A relationship on {record['id']!r} has unsupported keys: "
                    f"{sorted(unknown)}; expected {sorted(RELATIONSHIP_KEYS)}."
                )
            target = relationship.get("target")
            if not isinstance(target, str) or target not in by_id:
                raise ArchitectureManifestError(
                    f"Component {record['id']!r} has an unknown relationship target."
                )
            if not is_reference_type(relationship.get("typeId")):
                raise ArchitectureManifestError(
                    f"Relationship from {record['id']!r} needs an Ardoq reference type "
                    f"of at most {MAX_REFERENCE_TYPE_LENGTH} characters."
                )
            if FLOW_KEY in relationship:
                try:
                    flow_block(
                        relationship[FLOW_KEY],
                        f"The flow of the relationship from {record['id']!r} to {target!r}",
                    )
                except FlowRulesError as error:
                    raise ArchitectureManifestError(str(error)) from error
                # Two blocks for one reference would be two statements of what it
                # carries, and nothing says which of them holds.
                reference = (target, str(relationship.get("typeId")))
                if reference in declared:
                    raise ArchitectureManifestError(
                        f"The relationship from {record['id']!r} to {target!r} of type "
                        f"{reference[1]!r} declares more than one flow; declare one."
                    )
                declared.add(reference)

    component_depths(records)
    return ParsedManifest(schema_version=schema_version, records=records)


def parse_manifest_document(
    manifest: Any,
    *,
    today: Optional[date] = None,
    enforce_risk_policy: bool = True,
    risk_breaches_out: Optional[List[Tuple[str, str]]] = None,
    audit: Optional[AuditLogger] = None,
    allow_in_memory_calm: bool = False,
    default_calm_uses: Union[int, str] = USES,
    default_calm_flows_to: Union[int, str] = FLOWS_TO,
) -> ParsedManifest:
    """Validates a decoded manifest (or, when ``allow_in_memory_calm`` is True, an
    in-memory FINOS CALM document) against the schema and risk policy."""
    calm_model: Optional[CalmModel] = None
    if allow_in_memory_calm and calm_loader.is_calm_document(manifest):
        try:
            manifest, calm_model = calm_loader.project_calm_in_memory(
                manifest,
                default_uses=default_calm_uses,
                default_flows_to=default_calm_flows_to,
            )
        except (C4Error, RecursionError) as error:
            raise ArchitectureManifestError(f"CALM: {sanitize_for_log(error, 2000)}") from error

    reference_date = today or utc_now().date()
    parsed = validate_manifest_structure(manifest)
    parsed.calm = calm_model
    bound: Dict[Tuple[str, str], str] = {}
    component_ids = {r["id"] for r in parsed.records}
    try:
        for record in parsed.records:
            component_id = record["id"]
            context = f"Component {component_id!r}"
            if "technologies" in record:
                parsed.technologies[component_id] = parse_technologies(
                    record["technologies"], context
                )
            if "knownVulnerabilities" in record:
                parsed.known_vulnerabilities[component_id] = parse_cve_ids(
                    record["knownVulnerabilities"], context
                )
            if "c4Level" in record:
                parsed.c4_levels[component_id] = parse_c4_level(record["c4Level"], context)
            if "nfr" in record:
                parsed.nfr[component_id] = parse_nfr(record["nfr"], context)
            if "external" in record:
                if type(record["external"]) is not bool:
                    raise C4Error(f"{context}.external must be true or false.")
                if record["external"]:
                    parsed.external.add(component_id)
            if "exposure" in record:
                parsed.exposures[component_id] = parse_exposure(record["exposure"], context)
            if "repositories" in record:
                parsed.repositories[component_id] = parse_repositories(
                    record["repositories"], context
                )
            if "threatModelComponents" in record:
                parsed.threat_model_components[component_id] = parse_threat_model_components(
                    record["threatModelComponents"], context
                )
            if "runtime" in record:
                binding = parse_runtime(
                    record["runtime"], parsed.c4_levels.get(component_id), context
                )
                if binding.key in bound:
                    raise C4Error(
                        f"{context}.runtime binds the same resource as {bound[binding.key]!r}."
                    )
                bound[binding.key] = component_id
                parsed.runtime[component_id] = binding
            if "implementsPattern" in record:
                parsed.pattern_bindings[component_id] = parse_implements_pattern(
                    record["implementsPattern"],
                    parsed.c4_levels.get(component_id),
                    component_ids,
                    context,
                )
            if COMPONENT_KEY in record:
                parsed.ai_governance[component_id] = parse_ai_governance(
                    record[COMPONENT_KEY], component_id, component_ids, context
                )
            check_declared_fields(
                record.get("fields", {}), parsed.ai_governance.get(component_id), context
            )
        # After the loop: a rotation target is checked against every element's level.
        parsed.rotation = parse_rotations(parsed.records, parsed.c4_levels)
        validate_c4_hierarchy(parsed.records, parsed.c4_levels)
        if "policyExceptions" in manifest:
            parsed.policy_exceptions = parse_policy_exceptions(
                manifest["policyExceptions"], component_ids
            )
        if "deployments" in manifest:
            parsed.deployments = parse_deployments(
                manifest["deployments"], parsed.c4_levels, component_ids
            )
        if "interfaces" in manifest:
            parsed.interfaces = parse_interfaces(manifest["interfaces"], component_ids)
        if "risks" in manifest:
            breaches: Optional[List[Tuple[str, str]]] = (
                None
                if enforce_risk_policy
                else (risk_breaches_out if risk_breaches_out is not None else [])
            )
            parsed.risks = parse_risks(manifest["risks"], component_ids, reference_date, breaches)
            for risk in parsed.risks:
                if f"{RISK_ELEMENT_ID_PREFIX}{risk.id}" in component_ids:
                    raise ArchitectureManifestError(
                        f"Component id {RISK_ELEMENT_ID_PREFIX + risk.id!r} is the ID of the "
                        f"node of risk {risk.id!r}."
                    )
    except RiskPolicyViolation as error:
        if audit is not None:
            audit.log(
                "policy.violation",
                policy="risk-mitigation",
                risk_id=error.risk_id,
                reason=str(error),
            )
        raise ArchitectureManifestError(str(error)) from error
    except (TechnologyError, RiskError, C4Error) as error:
        raise ArchitectureManifestError(str(error)) from error
    return parsed


def _verify_spec_paths(parsed: ParsedManifest, base_dir: str) -> None:
    try:
        verify_spec_paths(parsed.interfaces, base_dir)
    except C4Error as error:
        raise ArchitectureManifestError(str(error)) from error


def load_manifest_path(
    manifest_path: str,
    *,
    today: Optional[date] = None,
    enforce_risk_policy: bool = True,
    risk_breaches_out: Optional[List[Tuple[str, str]]] = None,
    audit: Optional[AuditLogger] = None,
    default_calm_uses: Union[int, str] = USES,
    default_calm_flows_to: Union[int, str] = FLOWS_TO,
) -> ParsedManifest:
    """Reads a manifest file, a modular C4 repository or a FINOS CALM document/bundle,
    refusing symlinks at the root and every traversed path."""
    try:
        refuse_symlink_path(manifest_path, "Manifest path")
    except C4Error as error:
        raise ArchitectureManifestError(str(error)) from error

    if os.path.isdir(manifest_path):
        if calm_loader.is_calm_bundle(manifest_path):
            return _load_calm_source(
                manifest_path,
                None,
                today=today,
                enforce_risk_policy=enforce_risk_policy,
                risk_breaches_out=risk_breaches_out,
                audit=audit,
                default_calm_uses=default_calm_uses,
                default_calm_flows_to=default_calm_flows_to,
            )
        return _load_c4_repository(
            manifest_path,
            today=today,
            enforce_risk_policy=enforce_risk_policy,
            risk_breaches_out=risk_breaches_out,
            audit=audit,
        )

    try:
        file_stat = os.lstat(manifest_path)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ArchitectureManifestError("Manifest path is not a regular file.")
        with open(manifest_path, "rb") as manifest_file:
            content = manifest_file.read(MAX_MANIFEST_BYTES + 1)
        if len(content) > MAX_MANIFEST_BYTES:
            raise ArchitectureManifestError(
                f"Manifest exceeds the {MAX_MANIFEST_BYTES}-byte size limit."
            )
        manifest = parse_document(content.decode("utf-8"), "Manifest", is_yaml_path(manifest_path))
    except C4Error as error:
        raise ArchitectureManifestError(str(error)) from error
    except (OSError, UnicodeDecodeError) as error:
        raise ArchitectureManifestError(
            f"Could not read architecture manifest: {sanitize_for_log(error)}"
        ) from error

    if calm_loader.is_calm_document(manifest):
        return _load_calm_source(
            manifest_path,
            manifest,
            today=today,
            enforce_risk_policy=enforce_risk_policy,
            risk_breaches_out=risk_breaches_out,
            audit=audit,
            default_calm_uses=default_calm_uses,
            default_calm_flows_to=default_calm_flows_to,
        )

    parsed = parse_manifest_document(
        manifest,
        today=today,
        enforce_risk_policy=enforce_risk_policy,
        risk_breaches_out=risk_breaches_out,
        audit=audit,
    )
    _verify_spec_paths(parsed, os.path.dirname(os.path.abspath(manifest_path)))
    return parsed


def _load_c4_repository(
    manifest_path: str,
    *,
    today: Optional[date],
    enforce_risk_policy: bool,
    risk_breaches_out: Optional[List[Tuple[str, str]]],
    audit: Optional[AuditLogger],
) -> ParsedManifest:
    try:
        repository = load_repository(manifest_path)
    except C4Error as error:
        raise ArchitectureManifestError(str(error)) from error
    except OSError as error:
        raise ArchitectureManifestError(
            f"Could not read architecture repository: {sanitize_for_log(error)}"
        ) from error
    parsed = parse_manifest_document(
        repository.manifest,
        today=today,
        enforce_risk_policy=enforce_risk_policy,
        risk_breaches_out=risk_breaches_out,
        audit=audit,
    )
    parsed.repository = repository
    _verify_spec_paths(parsed, repository.root)
    return parsed


def _load_calm_source(
    manifest_path: str,
    document: Any,
    *,
    today: Optional[date],
    enforce_risk_policy: bool,
    risk_breaches_out: Optional[List[Tuple[str, str]]],
    audit: Optional[AuditLogger],
    default_calm_uses: Union[int, str],
    default_calm_flows_to: Union[int, str],
) -> ParsedManifest:
    try:
        source = calm_loader.load_calm(
            manifest_path,
            document,
            default_uses=default_calm_uses,
            default_flows_to=default_calm_flows_to,
        )
    except (C4Error, OSError, RecursionError) as error:
        raise ArchitectureManifestError(f"CALM: {sanitize_for_log(error, 2000)}") from error
    parsed = parse_manifest_document(
        source.manifest,
        today=today,
        enforce_risk_policy=enforce_risk_policy,
        risk_breaches_out=risk_breaches_out,
        audit=audit,
    )
    parsed.repository, parsed.calm = source.repository, source.model
    _verify_spec_paths(parsed, source.root)
    return parsed
