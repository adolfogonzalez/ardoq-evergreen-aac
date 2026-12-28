import argparse
import logging
from datetime import date
from typing import Any, Dict, List, NamedTuple, Optional, Tuple, Union

from ardoq_sync.architecture import calm_loader
from ardoq_sync.architecture.c4 import (
    FLOW_KEY,
    CatalogEntry,
    DeploymentMapping,
    RuntimeBinding,
)
from ardoq_sync.architecture.manifest_parser import (
    MAX_MANIFEST_BYTES,
    NODE_ID_PREFIX,
    RISK_REGISTER_NAME,
    RISK_REGISTER_NODE_ID,
    TECHNOLOGY_CATALOGUE_NAME,
    ArchitectureManifestError,
    ParsedManifest,
    canonical_bindings,
    catalogue_usage,
    component_depths,
    component_node_id,
    declared_fields,
    element_policy_findings,
    load_manifest_path,
    parse_manifest_document,
    risk_policy_summary,
    technology_catalog,
)
from ardoq_sync.architecture.patterns import ReferencePattern
from ardoq_sync.architecture.policy_config import PolicyConfigError, PolicyReport
from ardoq_sync.architecture.policy_engine import evaluate as evaluate_policies
from ardoq_sync.architecture.policy_engine import pattern_library
from ardoq_sync.architecture.risk import Risk
from ardoq_sync.config import Config
from ardoq_sync.connectors.estate_reads import PlacementReads
from ardoq_sync.data_flows.rules import (
    DECLARED_CONNECTIONS_FIELD,
    DECLARED_FLOWS_FIELD,
    FLOW_PROTOCOL_KEY,
    FLOW_TARGET_KEY,
    FLOW_TYPE_KEY,
    flow_block,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import (
    PATTERN_BUILDING_BLOCK_TYPE,
    PATTERN_TYPE,
    RISK_REGISTER_TYPE,
    RISK_TYPE,
    TECHNOLOGY_CATALOGUE_TYPE,
    TECHNOLOGY_STANDARD_TYPE,
    ResourceNode,
    pattern_node_id,
    technology_node_id,
)
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_ARCHITECTURE_AS_CODE
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

__all__ = [
    "ArchitectureAsCodeConnector",
    "ArchitectureManifestError",
    "MAX_MANIFEST_BYTES",
    "NODE_ID_PREFIX",
    "ParsedManifest",
    "PatternAssignment",
    "RISK_REGISTER_NAME",
    "RISK_REGISTER_NODE_ID",
    "TECHNOLOGY_CATALOGUE_NAME",
    "canonical_bindings",
    "catalogue_usage",
    "component_node_id",
    "declared_fields",
    "element_policy_findings",
    "main",
    "risk_policy_summary",
    "technology_catalog",
]


class PatternAssignment(NamedTuple):
    """The pattern binding one element publishes; score and RTO only on the solution."""

    pattern_id: str
    role: Optional[str]
    status: Optional[str]
    resiliency_score: Optional[int] = None
    rto_minutes: Optional[int] = None


class ArchitectureAsCodeConnector(PlacementReads):
    """Loads a checked-in JSON or YAML manifest, a modular C4 architecture
    repository or a FINOS CALM source as a ResourceNode graph."""

    def __init__(
        self,
        manifest_path: str,
        workspace_id: str,
        flags: Any = None,
        today: Optional[date] = None,
        enforce_risk_policy: bool = True,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        """``enforce_risk_policy`` false records risk-mitigation breaches in
        ``last_risk_violations`` and audits them instead of rejecting the manifest;
        the sync and drift use it, every gate keeps the default."""
        super().__init__(source_name="ArchitectureAsCode", flags=flags, settings=settings)
        self._audit = AuditLogger("ArchitectureAsCodeConnector")
        self.last_policy_report: Optional[PolicyReport] = None
        self.last_risk_summary: Optional[Dict[str, int]] = None
        self.last_repository_links: List[Tuple[ResourceNode, str]] = []
        self.last_threat_model_links: List[Tuple[ResourceNode, Tuple[str, str]]] = []
        self.last_runtime_links: List[Tuple[ResourceNode, RuntimeBinding]] = []
        self.last_canonical_bindings: Dict[str, Dict[str, Any]] = {}
        # The model and pattern library of the last read: the sync works out its
        # runtime-bound nodes' drift status from them (ADR 0031).
        self.last_parsed: Optional[ParsedManifest] = None
        self.last_patterns: Optional[Dict[str, ReferencePattern]] = None
        self.last_risk_violations: List[Dict[str, str]] = []
        self.enforce_risk_policy = enforce_risk_policy
        self.manifest_path = manifest_path
        self.workspace_id = workspace_id
        self._today = today

    def release_run_data(self) -> None:
        self.last_repository_links = []
        self.last_threat_model_links = []
        self.last_runtime_links = []
        self.last_canonical_bindings = {}
        self.last_parsed = None
        self.last_patterns = None

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["ArchitectureAsCodeConnector"]:
        active = settings or Config.current()
        log = logging.getLogger(f"{__name__}.ArchitectureAsCodeConnector")
        if not flags.is_enabled(FF_CONNECTOR_ARCHITECTURE_AS_CODE, default=False):
            return None

        manifest_path = active.architecture_as_code_manifest_path
        workspace_id = active.architecture_as_code_ardoq_workspace_id or active.ardoq_workspace_id
        if not manifest_path:
            log.warning("ARCHITECTURE_AS_CODE_MANIFEST_PATH is not configured - skipping.")
            return None
        if not workspace_id:
            log.warning("No Ardoq workspace is configured for Architecture-as-Code - skipping.")
            return None
        return cls(
            manifest_path, workspace_id, flags=flags, enforce_risk_policy=False, settings=settings
        )

    def get_ardoq_workspace_id(self) -> str:
        return self.workspace_id

    def fetch_data(self) -> List[Dict[str, Any]]:
        """Architecture manifests are synchronized through the model-tree path."""
        return []

    def fetch_resource_tree(self) -> List[ResourceNode]:
        return self.resource_tree(self.load_manifest())

    def resource_tree(self, parsed: ParsedManifest) -> List[ResourceNode]:
        """The nodes of a manifest already read with ``load_manifest``."""
        patterns, library_loaded = self._load_pattern_library(parsed)
        self.last_parsed, self.last_patterns = parsed, patterns
        self.last_policy_report = (
            self._evaluate_policies(parsed, patterns) if library_loaded else None
        )
        self.last_risk_summary = risk_policy_summary(parsed, self._today or utc_now().date())
        nodes = self._component_nodes(
            parsed,
            self._pattern_assignments(parsed, self.last_policy_report),
            self.last_policy_report,
        )
        by_id = {node.id: node for node in nodes}
        self.last_repository_links = [
            (by_id[component_node_id(element_id)], repository)
            for element_id in sorted(parsed.repositories)
            for repository in parsed.repositories[element_id]
        ]
        self.last_threat_model_links = [
            (by_id[component_node_id(element_id)], reference)
            for element_id in sorted(parsed.threat_model_components)
            for reference in parsed.threat_model_components[element_id]
        ]
        self.last_runtime_links = [
            (by_id[component_node_id(element_id)], parsed.runtime[element_id])
            for element_id in sorted(parsed.runtime)
        ]
        self.last_canonical_bindings = canonical_bindings(parsed)
        nodes.extend(self._risk_nodes(parsed.risks))
        nodes.extend(self._pattern_nodes(parsed, patterns))
        nodes.extend(self._catalogue_nodes(technology_catalog(parsed)))
        self._log.info(
            "Loaded architecture %s v%d: %d components, %d risks, %d deployment mappings.",
            "repository" if parsed.repository else "manifest",
            parsed.schema_version,
            len(parsed.records),
            len(parsed.risks),
            len(parsed.deployments),
        )
        return nodes

    def _load_pattern_library(
        self, parsed: ParsedManifest
    ) -> Tuple[Optional[Dict[str, ReferencePattern]], bool]:
        try:
            return pattern_library(parsed, self.settings.reference_patterns_path), True
        except PolicyConfigError as error:
            self._log.error("Reference pattern library is invalid: %s", sanitize_for_log(error))
            self._audit.log("policy.violation", policy="policy-config", reason=str(error))
            return None, False

    def _evaluate_policies(
        self,
        parsed: ParsedManifest,
        patterns: Optional[Dict[str, ReferencePattern]] = None,
    ) -> Optional[PolicyReport]:
        try:
            report = evaluate_policies(parsed, self._today or utc_now().date(), patterns=patterns)
        except PolicyConfigError as error:
            self._log.error("Architecture policies are invalid: %s", sanitize_for_log(error))
            self._audit.log("policy.violation", policy="policy-config", reason=str(error))
            return None
        for violation in report.errors:
            self._audit.log(
                "policy.violation",
                policy=violation.rule,
                element_id=violation.element_id or "",
                reason=violation.message,
            )
        self._log.info(
            "Architecture policies: %d error(s), %d warning(s), %d waived.",
            len(report.errors),
            len(report.warnings),
            len(report.waived),
        )
        return report

    def load_manifest(self) -> ParsedManifest:
        """Reads a manifest file, an architecture repository or a CALM source."""
        self.last_risk_violations = []
        breaches: List[Tuple[str, str]] = []
        parsed = load_manifest_path(
            self.manifest_path,
            today=self._today,
            enforce_risk_policy=self.enforce_risk_policy,
            risk_breaches_out=breaches,
            audit=self._audit,
            default_calm_uses=self.settings.calm_reference_type_uses,
            default_calm_flows_to=self.settings.calm_reference_type_flows_to,
        )
        if not self.enforce_risk_policy and breaches:
            self._record_risk_breaches(breaches)
        return parsed

    def parse_manifest(
        self, manifest: Any, *, allow_in_memory_calm: bool = False
    ) -> ParsedManifest:
        """Validates a decoded manifest against the schema and the risk policy."""
        self.last_risk_violations = []
        breaches: List[Tuple[str, str]] = []
        parsed = parse_manifest_document(
            manifest,
            today=self._today,
            enforce_risk_policy=self.enforce_risk_policy,
            risk_breaches_out=breaches,
            audit=self._audit,
            allow_in_memory_calm=allow_in_memory_calm,
            default_calm_uses=self.settings.calm_reference_type_uses,
            default_calm_flows_to=self.settings.calm_reference_type_flows_to,
        )
        if not self.enforce_risk_policy and breaches:
            self._record_risk_breaches(breaches)
        return parsed

    def _record_risk_breaches(self, breaches: List[Tuple[str, str]]) -> None:
        self.last_risk_violations = [
            {"riskId": risk_id, "message": message} for risk_id, message in breaches
        ]
        for risk_id, message in breaches:
            self._log.error(
                "Risk policy breach (recorded, not enforced here): %s", sanitize_for_log(message)
            )
            self._audit.log(
                "policy.violation", policy="risk-mitigation", risk_id=risk_id, reason=message
            )

    def _pattern_assignments(
        self, parsed: ParsedManifest, report: Optional[PolicyReport]
    ) -> Dict[str, PatternAssignment]:
        outcomes = {
            outcome["solutionId"]: outcome
            for outcome in (report.pattern_conformance if report else [])
        }
        depths = component_depths(parsed.records)
        assignments: Dict[str, PatternAssignment] = {}
        claimed_at: Dict[str, int] = {}
        order = sorted(parsed.pattern_bindings, key=lambda sid: (-depths[sid], sid))
        for solution_id in order:
            binding = parsed.pattern_bindings[solution_id]
            outcome = outcomes.get(solution_id, {})
            status = outcome.get("status")
            claims: List[Tuple[str, Optional[str]]] = [(solution_id, None)]
            claims.extend(binding.role_bindings)
            for element_id, role in claims:
                if element_id in assignments:
                    held = assignments[element_id]
                    if claimed_at[element_id] == depths[solution_id] and (
                        (held.pattern_id, held.role) != (binding.pattern_id, role)
                    ):
                        self._log.warning(
                            "Element %s is bound by two solutions at the same depth; "
                            "publishing its first binding only.",
                            sanitize_for_log(element_id),
                        )
                    continue
                is_solution = role is None
                assignments[element_id] = PatternAssignment(
                    binding.pattern_id,
                    role,
                    status,
                    outcome.get("resiliencyScore") if is_solution else None,
                    outcome.get("effectiveRtoMinutes") if is_solution else None,
                )
                claimed_at[element_id] = depths[solution_id]
        return assignments

    def _pattern_nodes(
        self, parsed: ParsedManifest, patterns: Optional[Dict[str, ReferencePattern]]
    ) -> List[ResourceNode]:
        if not patterns:
            return []
        implemented = sorted(
            {
                binding.pattern_id
                for binding in parsed.pattern_bindings.values()
                if binding.pattern_id in patterns
            }
        )
        nodes: List[ResourceNode] = []
        for pattern_id in implemented:
            pattern = patterns[pattern_id]
            root_id = pattern_node_id(pattern.id)
            nodes.append(
                ResourceNode(
                    id=root_id,
                    name=pattern.name,
                    depth=0,
                    source=self.source_name,
                    description=pattern.description,
                    resource_type=PATTERN_TYPE,
                    extra_fields={
                        "pattern_id": pattern.id,
                        "pattern_version": pattern.version,
                        "pattern_category": pattern.category,
                    },
                )
            )
            for role, block in pattern.building_blocks.items():
                nodes.append(
                    ResourceNode(
                        id=pattern_node_id(pattern.id, role),
                        name=f"{pattern.name}: {role}",
                        depth=1,
                        source=self.source_name,
                        parent_id=root_id,
                        description=f"Building block {role} of {pattern.name}.",
                        resource_type=PATTERN_BUILDING_BLOCK_TYPE,
                        extra_fields={
                            "pattern_id": pattern.id,
                            "pattern_role": role,
                            "cardinality": block.cardinality,
                            "allowed_c4_levels": ", ".join(block.allowed_c4_levels),
                            "allowed_technologies": ", ".join(block.allowed_technologies),
                        },
                    )
                )
        return nodes

    def _catalogue_nodes(self, catalog: List[CatalogEntry]) -> List[ResourceNode]:
        if not catalog:
            return []
        root_id = technology_node_id()
        nodes = [
            ResourceNode(
                id=root_id,
                name=TECHNOLOGY_CATALOGUE_NAME,
                depth=0,
                source=self.source_name,
                resource_type=TECHNOLOGY_CATALOGUE_TYPE,
                description="Technologies catalogued in the architecture repository's "
                "10-standards/.",
            )
        ]
        for entry in sorted(catalog, key=lambda e: e.name.lower()):
            replacement = f" Use {entry.replacement} instead." if entry.replacement else ""
            extra: Dict[str, Any] = {
                "technology_status": entry.status,
                "technology_cpe": entry.cpe or "",
                "technology_replacement": entry.replacement or "",
                "technology_owner": entry.owner or "",
            }
            stamp_dog_tag_fields(extra, {"dog_tag": entry.trmp or ""})
            nodes.append(
                ResourceNode(
                    id=technology_node_id(entry.name),
                    name=entry.name,
                    depth=1,
                    source=self.source_name,
                    parent_id=root_id,
                    description=f"Catalogued as {entry.status} in {entry.path}.{replacement}",
                    resource_type=TECHNOLOGY_STANDARD_TYPE,
                    extra_fields=extra,
                )
            )
        return nodes

    def _component_nodes(
        self,
        parsed: ParsedManifest,
        assignments: Optional[Dict[str, PatternAssignment]] = None,
        report: Optional[PolicyReport] = None,
    ) -> List[ResourceNode]:
        usage = catalogue_usage(parsed)
        findings = element_policy_findings(report) if report is not None else None
        depths = component_depths(parsed.records)
        # A declared rotation block reaches the tree only with the feature on (ADR 0033).
        rotation = parsed.rotation if self.placement_on() else {}
        deployed_on: Dict[str, List[DeploymentMapping]] = {}
        for mapping in parsed.deployments:
            deployed_on.setdefault(mapping.element_id, []).append(mapping)
        # The connections a CALM file declares and none of its flows crosses, for
        # the canonical model alone too (ADR 0083). A manifest's relationship has
        # only a type, which hosting and technologies share, and is not one.
        unflowed: Dict[str, List[Dict[str, str]]] = {}
        for connection in parsed.calm.connections_without_flow if parsed.calm else ():
            unflowed.setdefault(connection.source, []).append(
                {
                    FLOW_TARGET_KEY: component_node_id(connection.target),
                    FLOW_TYPE_KEY: str(connection.reference_type),
                    **({FLOW_PROTOCOL_KEY: connection.protocol} if connection.protocol else {}),
                }
            )
        nodes: List[ResourceNode] = []
        for record in parsed.records:
            component_id = record["id"]
            connected = unflowed.get(component_id)
            parent_id = record.get("parentId")
            assignment = (assignments or {}).get(component_id)
            relationships: List[Tuple[str, Union[int, str]]] = [
                (component_node_id(relationship["target"]), relationship["typeId"])
                for relationship in record.get("relationships", [])
            ]
            # What a relationship is declared to carry, for the canonical model
            # alone (ADR 0074): no field of Ardoq holds it, and an element that
            # declares none is the node it was.
            flows: List[Dict[str, str]] = [
                {
                    FLOW_TARGET_KEY: component_node_id(relationship["target"]),
                    FLOW_TYPE_KEY: str(relationship["typeId"]),
                    **flow_block(relationship[FLOW_KEY], f"{component_id}.relationships"),
                }
                for relationship in record.get("relationships", [])
                if FLOW_KEY in relationship
            ]
            related = set(relationships)
            for mapping in deployed_on.get(component_id, []):
                deployment: Tuple[str, Union[int, str]] = (
                    component_node_id(mapping.node_id),
                    mapping.type_id
                    if mapping.type_id is not None
                    else self.settings.ardoq_reference_type_connects,
                )
                if deployment not in related:
                    related.add(deployment)
                    relationships.append(deployment)
            catalog_status: Optional[str] = None
            catalogued: List[str] = []
            if component_id in usage:
                catalog_status, catalogued = usage[component_id]
            for name in catalogued:
                standard: Tuple[str, Union[int, str]] = (
                    technology_node_id(name),
                    self.settings.ardoq_reference_type_connects,
                )
                if standard not in related:
                    related.add(standard)
                    relationships.append(standard)
            nodes.append(
                ResourceNode(
                    id=component_node_id(component_id),
                    name=record["name"],
                    depth=depths[component_id],
                    source=self.source_name,
                    parent_id=(component_node_id(parent_id) if parent_id else None),
                    description=record.get("description", ""),
                    resource_type=record["type"],
                    extra_fields={
                        **declared_fields(
                            record.get("fields", {}),
                            parsed.ai_governance.get(component_id),
                            component_id in parsed.external,
                            rotation.get(component_id),
                        ),
                        **({DECLARED_FLOWS_FIELD: flows} if flows else {}),
                        **({DECLARED_CONNECTIONS_FIELD: connected} if connected else {}),
                    },
                    relationships=relationships,
                    technologies=[t.to_dict() for t in parsed.technologies.get(component_id, [])],
                    known_vulnerabilities=list(parsed.known_vulnerabilities.get(component_id, [])),
                    c4_level=parsed.c4_levels.get(component_id),
                    nfr_requirements=dict(parsed.nfr.get(component_id, {})),
                    security_interfaces=[
                        dict(item) for item in parsed.interfaces.get(component_id, [])
                    ],
                    pattern_id=assignment.pattern_id if assignment else None,
                    pattern_role=assignment.role if assignment else None,
                    pattern_conformance=assignment.status if assignment else None,
                    pattern_resiliency_score=assignment.resiliency_score if assignment else None,
                    pattern_rto_minutes=assignment.rto_minutes if assignment else None,
                    technology_catalog_status=catalog_status,
                    policy_violations=(
                        list(findings.get(component_id, [])) if findings is not None else None
                    ),
                )
            )
        return nodes

    def _risk_nodes(self, risks: List[Risk]) -> List[ResourceNode]:
        if not risks:
            return []
        nodes = [
            ResourceNode(
                id=RISK_REGISTER_NODE_ID,
                name=RISK_REGISTER_NAME,
                depth=0,
                source=self.source_name,
                resource_type=RISK_REGISTER_TYPE,
                description="Risks declared in the architecture manifest.",
            )
        ]
        for risk in risks:
            nodes.append(
                ResourceNode(
                    id=f"{NODE_ID_PREFIX}risk-{risk.id}",
                    name=risk.id,
                    depth=1,
                    source=self.source_name,
                    parent_id=RISK_REGISTER_NODE_ID,
                    description=risk.statement,
                    resource_type=RISK_TYPE,
                    extra_fields=risk.fields(),
                    relationships=[
                        (component_node_id(c), self.settings.ardoq_reference_type_connects)
                        for c in risk.component_ids
                    ],
                )
            )
        return nodes


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate an architecture manifest (JSON or YAML), a modular C4 "
        "repository, or a FINOS CALM document or bundle."
    )
    parser.add_argument(
        "manifest", help="A JSON or YAML manifest or CALM file, or a repository or CALM bundle"
    )
    args = parser.parse_args()
    connector = ArchitectureAsCodeConnector(args.manifest, "validation-only")
    try:
        parsed = connector.load_manifest()
        connector.resource_tree(parsed)
    except ArchitectureManifestError as error:
        parser.error(str(error))
    kind = "repository" if parsed.repository else "manifest"
    kind = calm_loader.source_kind(parsed.calm, parsed.repository is not None) or kind
    print(f"Architecture {kind} is valid: {args.manifest}")
    print(
        f"  {len(parsed.records)} elements, {len(parsed.risks)} risks, "
        f"{len(parsed.deployments)} deployment mappings, "
        f"{sum(len(v) for v in parsed.interfaces.values())} interfaces"
    )
    if parsed.repository:
        repository = parsed.repository
        print(
            f"  {len(repository.requirements)} requirements, "
            f"{len(repository.decisions)} decisions, "
            f"{len(repository.technology_catalog)} catalogued technologies, "
            f"{len(repository.policies)} policies"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
