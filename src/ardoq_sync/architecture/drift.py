"""Architectural drift: the declared C4 model against discovered cloud inventory.

A deployment or infrastructure node declares a ``runtime`` binding to the
identifier its provider's connector records. Against the inventory of the
providers that were supplied:

- phantom: a binding with no discovered resource;
- shadow: a discovered resource no binding claims;
- configuration: a bound resource whose type or reported properties differ from
  the declaration;
- resiliency: a bound resource whose observed multi-zone, encryption at rest or
  backup retention falls short of what the node declares in its ``nfr``
  (inherited down its runtime parents) or what the reference pattern roles it
  hosts require. Observations come only from verified provider fields
  (resiliency_evidence.py); a declared capability the inventory cannot show is
  listed as not observable, never as compliant.

Given the ServiceNow tree of the same run, a bound resource that a ServiceNow
configuration item names is also checked against what the CMDB holds for it
(ADR 0032): hardware whose vendor support or warranty has ended is resiliency
drift on ``hardwareSupport``, and an installed product past its support that no
element hosted on the node declares is configuration drift on ``technologies``.
Without that tree neither is checked.

A resiliency finding is high severity when the node hosts a tier 1 element, an
element named by a critical-impact risk, or a pattern role whose profile is tier
1; only high findings count as drift for ``--fail-on-drift``.

Providers without inventory are listed as not evaluated rather than reported as
phantoms. Open ports are not checked: no connector collects network rules.

The report also states each binding it compared, whatever it found of it: a
report that lists differences alone cannot tell a binding that was compared and
agrees from one the comparison never saw (ADR 0079).
"""

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import (
    TYPE_CHECKING,
    Any,
    Dict,
    Final,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from ardoq_sync.architecture.ai_policy import NODE_MITIGATIONS
from ardoq_sync.architecture.c4 import RUNTIME_PROVIDERS, RuntimeBinding
from ardoq_sync.architecture.calm_controls import capability_ccc_controls
from ardoq_sync.architecture.conformance import (
    PatternConformanceChecker,
    deployment_index,
    hosting_nodes,
    parent_index,
    runtime_capabilities,
)
from ardoq_sync.architecture.patterns import ReferencePattern, ResiliencyProfile
from ardoq_sync.architecture.resiliency_evidence import (
    CAPABILITY_BACKUP_RETENTION,
    CAPABILITY_ENCRYPTION_AT_REST,
    CAPABILITY_MULTI_ZONE,
    VMWARE_HA_FIELD,
    Observation,
    observe,
)
from ardoq_sync.models import ResourceNode, is_found_gone
from ardoq_sync.utils.json_types import is_json_array, is_json_object, is_mapping
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.resource_ids import arn_tail, gcp_alias_keys
from ardoq_sync.utils.security import sanitize_for_log

if TYPE_CHECKING:
    from ardoq_sync.architecture.manifest_parser import ParsedManifest

# extra_fields key holding each connector's resource identifier. Grouping nodes
# (accounts, regions, types, stacks) lack it and are never treated as resources;
# VMware datacenters and clusters carry it, so a deployment node can bind one.
PROVIDER_ID_FIELDS: Dict[str, str] = {
    "aws": "identifier",
    "azure": "azure_id",
    "gcp": "full_name",
    "oci": "oci_id",
    # The vCenter identifier, such as vm-101: unique within one vCenter.
    "vmware": "vmware_id",
}
# Bronze tree files written by SyncManager as "<Source>_tree", lower-cased by the store.
PROVIDER_INVENTORY_FILES: Dict[str, str] = {
    "aws": "aws_tree_raw.json",
    "azure": "azure_tree_raw.json",
    "gcp": "gcp_tree_raw.json",
    "oci": "oci_tree_raw.json",
    "vmware": "vmware_tree_raw.json",
}
# The ServiceNow tree of the same sync, whose items say when a bound resource's
# hardware and installed software leave support (ADR 0032).
SERVICENOW_INVENTORY_FILE = "servicenow_tree_raw.json"
MAX_INVENTORY_FILE_BYTES = 256 * 1024 * 1024
# Containers a connector's tree records with a provider ID. A deployment node may bind
# one, but an unbound one is a place resources run in, not shadow infrastructure.
GROUPING_RESOURCE_TYPES: Final[FrozenSet[str]] = frozenset(
    {"VMwareDatacenter", "VMwareCluster", "Compartment"}
)
# Shadow resources can number in the thousands; the report lists a bounded sample.
MAX_LISTED_SHADOW = 500

RESILIENCY_DRIFT_KIND = "resiliency_drift"
HARDWARE_SUPPORT_PROPERTY = "hardwareSupport"
TECHNOLOGIES_ATTRIBUTE = "technologies"
IN_SUPPORT = "in support"
MAX_ASSET_TEXT = 200
# What a ServiceNow configuration item says of the hardware and software it is.
_HARDWARE_SUPPORT_FIELD = "hardware_end_of_support_date"
_WARRANTY_FIELD = "warranty_expiration_date"
_EOL_SOFTWARE_FIELD = "eol_software"
_EOL_SOFTWARE_SEPARATOR = ";"
_RUNTIME_BINDINGS_FIELD = "runtime_bindings"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
_CRITICAL_TIER = 1
_CRITICAL_IMPACT = "critical"

_audit = AuditLogger("DriftEngine")


class DriftError(ValueError):
    """Raised when an inventory cannot be read."""


@dataclass(frozen=True)
class DiscoveredResource:
    provider: str
    resource_id: str
    name: str
    resource_type: str
    properties: Mapping[str, Any]
    # The bounded provider fields a connector keeps for resiliency (Azure, GCP).
    resiliency: Mapping[str, Any] = field(default_factory=dict[str, Any])
    # A datacenter, cluster or compartment: bindable, never counted as shadow.
    grouping: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "provider": self.provider,
            "resourceId": self.resource_id,
            "name": self.name,
            "resourceType": self.resource_type,
        }


@dataclass
class DriftReport:
    generated_at: str
    providers_evaluated: List[str]
    not_evaluated: List[Dict[str, str]] = field(default_factory=list[Dict[str, str]])
    # Each binding that was held against its provider's inventory, as the design
    # declares it, phantoms among them.
    bindings_compared: List[Dict[str, str]] = field(default_factory=list[Dict[str, str]])
    phantom: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    shadow: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    shadow_total: int = 0
    configuration: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    resiliency_drift: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    resiliency_not_observable: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])

    @property
    def high_resiliency_drift(self) -> List[Dict[str, Any]]:
        return [f for f in self.resiliency_drift if f["severity"] == SEVERITY_HIGH]

    @property
    def has_drift(self) -> bool:
        return bool(
            self.phantom or self.shadow_total or self.configuration or self.high_resiliency_drift
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generatedAt": self.generated_at,
            "providersEvaluated": self.providers_evaluated,
            "notEvaluated": self.not_evaluated,
            "bindingsCompared": self.bindings_compared,
            "summary": {
                "phantom": len(self.phantom),
                "shadow": self.shadow_total,
                "configuration": len(self.configuration),
                "resiliency": len(self.resiliency_drift),
                "resiliencyHigh": len(self.high_resiliency_drift),
            },
            "phantom": self.phantom,
            "shadow": self.shadow,
            "shadowListed": len(self.shadow),
            "configuration": self.configuration,
            "resiliencyDrift": self.resiliency_drift,
            "resiliencyNotObservable": self.resiliency_not_observable,
            "unsupportedChecks": ["openPorts"],
        }


def resource_key(provider: str, extra_fields: object) -> Optional[str]:
    """The key a runtime binding finds a discovered node under: the provider's ID field
    lower-cased, as ``RuntimeBinding.key`` lower-cases the declared ID. None when the
    node has no ID, as grouping nodes do."""
    if not is_mapping(extra_fields):
        return None
    resource_id = extra_fields.get(PROVIDER_ID_FIELDS[provider])
    return resource_id.lower() if isinstance(resource_id, str) and resource_id else None


def resource_keys(provider: str, node: ResourceNode) -> Tuple[str, ...]:
    """Every lower-cased ID ``node`` is known by: its provider ID first, then a VMware
    instance UUID, an AWS ARN and its resource part, or a Google Cloud asset name
    without its service."""
    primary = resource_key(provider, node.extra_fields)
    if primary is None:
        return ()
    keys = [primary]
    fields = node.extra_fields
    if provider == "vmware" and isinstance(fields.get("instance_uuid"), str):
        keys.append(str(fields["instance_uuid"]).lower())
    properties: object = fields.get("properties")
    arn = properties.get("Arn") if is_json_object(properties) else None
    if provider == "aws" and isinstance(arn, str) and arn.lower().startswith("arn:aws"):
        keys += [arn.lower(), arn_tail(arn).lower()]
    if provider == "gcp":
        keys += gcp_alias_keys(fields.get("full_name"))
    return tuple(dict.fromkeys(keys))


def _alias_keys(provider: str, extra: Mapping[str, Any]) -> Tuple[str, ...]:
    """Secondary lower-cased identifiers a runtime binding may name ``extra`` by."""
    keys: List[str] = []
    if provider == "gcp":
        keys.extend(gcp_alias_keys(extra.get(PROVIDER_ID_FIELDS["gcp"])))
    if provider == "vmware" and isinstance(extra.get("instance_uuid"), str):
        uuid = extra["instance_uuid"].strip().lower()
        if uuid:
            keys.append(uuid)
    properties = extra.get("properties")
    arn = properties.get("Arn") if is_mapping(properties) else None
    if provider == "aws" and isinstance(arn, str) and arn.lower().startswith("arn:aws"):
        keys.extend((arn.lower(), arn_tail(arn).lower()))
    return tuple(dict.fromkeys(keys))


def _index_provider_resources(
    provider: str, nodes: Iterable[Mapping[str, Any]]
) -> Tuple[Dict[str, DiscoveredResource], Dict[str, str]]:
    """Returns (primary_key -> resource, any_key -> primary_key) for one provider."""
    id_field = PROVIDER_ID_FIELDS[provider]
    resources: Dict[str, DiscoveredResource] = {}
    aliases: Dict[str, str] = {}
    for node in nodes:
        if not is_mapping(node):
            continue
        extra: object = node.get("extra_fields") or {}
        key = resource_key(provider, extra)
        if key is None or not is_mapping(extra):
            continue
        resource_id = str(extra[id_field])
        properties = extra.get("properties")
        resiliency: object = extra.get("resiliency")
        if provider == "vmware" and isinstance(extra.get(VMWARE_HA_FIELD), bool):
            # A cluster's own record says whether it restarts machines elsewhere.
            resiliency = {VMWARE_HA_FIELD: extra[VMWARE_HA_FIELD]}
        resource_type = str(node.get("resource_type") or node.get("type") or "")
        resources[key] = DiscoveredResource(
            provider=provider,
            resource_id=resource_id,
            name=str(node.get("name") or resource_id),
            resource_type=resource_type,
            properties=properties if is_mapping(properties) else {},
            resiliency=resiliency if is_mapping(resiliency) else {},
            grouping=resource_type in GROUPING_RESOURCE_TYPES,
        )
        aliases[key] = key
        for alias in _alias_keys(provider, extra):
            aliases.setdefault(alias, key)
    return resources, aliases


@dataclass
class _Expectation:
    """What one runtime node must show: capability -> required value, and why."""

    required: Dict[str, Union[bool, int]] = field(default_factory=dict[str, Union[bool, int]])
    patterns: List[Dict[str, str]] = field(default_factory=list[Dict[str, str]])
    high: bool = False
    # The node hosts an AI-governed element or a dataset one is grounded on (ADR 0030).
    ai_governed: bool = False

    def require(self, capability: str, value: Union[bool, int]) -> None:
        if isinstance(value, bool):
            if value:
                self.required[capability] = True
        elif value > 0:
            current = self.required.get(capability, 0)
            self.required[capability] = max(int(current), value)

    def raise_to(self, profile: ResiliencyProfile) -> None:
        self.require(CAPABILITY_MULTI_ZONE, profile.multi_zone)
        self.require(CAPABILITY_ENCRYPTION_AT_REST, profile.encryption_at_rest)
        self.require(CAPABILITY_BACKUP_RETENTION, profile.min_backup_retention_days)


def resiliency_expectations(
    parsed: "ParsedManifest", patterns: Optional[Mapping[str, ReferencePattern]] = None
) -> Dict[str, _Expectation]:
    """Runtime-bound node id -> its declared capabilities, raised by hosted pattern roles."""
    parents = parent_index(parsed.records)
    expectations: Dict[str, _Expectation] = {}
    for node_id in parsed.runtime:
        expectation = _Expectation()
        declared = runtime_capabilities(node_id, parents, parsed.c4_levels, parsed.nfr)
        for capability in (CAPABILITY_MULTI_ZONE, CAPABILITY_ENCRYPTION_AT_REST):
            if declared.get(capability) is True:
                expectation.require(capability, True)
        retention = declared.get(CAPABILITY_BACKUP_RETENTION)
        if isinstance(retention, int) and not isinstance(retention, bool):
            expectation.require(CAPABILITY_BACKUP_RETENTION, retention)
        expectations[node_id] = expectation

    critical = {
        element_id for element_id, nfr in parsed.nfr.items() if nfr.get("tier") == _CRITICAL_TIER
    } | {
        element_id
        for risk in parsed.risks
        if risk.impact == _CRITICAL_IMPACT
        for element_id in risk.component_ids
    }
    # A critical system, container, component or runtime node makes every node it runs
    # on a high-severity expectation, as the resiliency rule reads them.
    deployed_on = deployment_index(parsed.deployments)
    children: Dict[str, List[str]] = {}
    for element_id, parent in parents.items():
        if parent:
            children.setdefault(parent, []).append(element_id)
    for element_id in critical:
        hosts = hosting_nodes(element_id, parsed.c4_levels, parents, deployed_on, children)
        for node_id in hosts or ():
            if node_id in expectations:
                expectations[node_id].high = True
    for element_id, governance in parsed.ai_governance.items():
        for hosted_id in (element_id, *governance.grounding_datasets):
            hosts = hosting_nodes(hosted_id, parsed.c4_levels, parents, deployed_on, children)
            for node_id in hosts or ():
                if node_id in expectations:
                    expectations[node_id].ai_governed = True

    if not patterns:
        return expectations
    checker = PatternConformanceChecker(
        records=parsed.records,
        c4_levels=parsed.c4_levels,
        technologies=parsed.technologies,
        deployments=parsed.deployments,
        patterns=patterns,
        capabilities=lambda node: runtime_capabilities(node, parents, parsed.c4_levels, parsed.nfr),
    )
    for solution_id in sorted(parsed.pattern_bindings):
        binding = parsed.pattern_bindings[solution_id]
        pattern = patterns.get(binding.pattern_id)
        if pattern is None:
            continue
        for element_id, role in binding.role_bindings:
            if role not in pattern.building_blocks:
                continue
            profile = pattern.profile_for(role)
            for node_id in checker.hosting_nodes(element_id) or []:
                hosted = expectations.get(node_id)
                if hosted is None:
                    continue
                hosted.raise_to(profile)
                hosted.high = hosted.high or profile.tier == _CRITICAL_TIER
                hosted.patterns.append(
                    {"patternId": pattern.id, "role": role, "solutionId": solution_id}
                )
    return expectations


def _resiliency_drift(
    element_id: str,
    resource: DiscoveredResource,
    expectation: _Expectation,
    report: DriftReport,
) -> None:
    observations = observe(
        resource.provider, resource.resource_type, resource.properties, resource.resiliency
    )
    for capability in sorted(expectation.required):
        expected = expectation.required[capability]
        observation: Optional[Observation] = observations.get(capability)
        base = {
            "elementId": element_id,
            "resourceId": resource.resource_id,
            "provider": resource.provider,
            "property": capability,
            "expected": expected,
            "cccControlIds": list(capability_ccc_controls((capability,))),
            "aigfControlIds": (
                [NODE_MITIGATIONS[capability]]
                if expectation.ai_governed and capability in NODE_MITIGATIONS
                else []
            ),
        }
        if observation is None or observation.value is None:
            report.resiliency_not_observable.append(
                {
                    **base,
                    "evidenceField": observation.evidence_field if observation else None,
                    "reason": (
                        observation.reason
                        if observation and observation.reason
                        else f"no verified field shows {capability} for "
                        f"{resource.provider} {resource.resource_type or 'resources'}"
                    ),
                }
            )
            continue
        actual = observation.value
        short = actual is False if isinstance(expected, bool) else int(actual) < expected
        if short:
            report.resiliency_drift.append(
                {
                    "kind": RESILIENCY_DRIFT_KIND,
                    **base,
                    "actual": actual,
                    "evidenceField": observation.evidence_field,
                    "severity": SEVERITY_HIGH if expectation.high else SEVERITY_MEDIUM,
                    "patterns": list(expectation.patterns),
                }
            )


def detect_drift(
    parsed: "ParsedManifest",
    inventory: Mapping[str, Iterable[Mapping[str, Any]]],
    generated_at: datetime,
    patterns: Optional[Mapping[str, ReferencePattern]] = None,
    list_unclaimed: bool = True,
    servicenow: Optional[Iterable[Mapping[str, Any]]] = None,
) -> DriftReport:
    """Compares runtime bindings with the inventory of each supplied provider.

    ``patterns`` is the reference pattern library; when given, a node must also
    meet the resiliency profile of every pattern role it hosts. With
    ``list_unclaimed`` false, the resources no binding claims are not counted or
    listed, for a caller that reads only the bound elements' drift.
    ``servicenow`` is the ServiceNow tree of the same run; when given, a bound
    resource one of its configuration items names is checked against that item's
    hardware support and unsupported software, as of ``generated_at``.
    """
    indexed = {
        provider: _index_provider_resources(provider, nodes)
        for provider, nodes in inventory.items()
        if provider in PROVIDER_ID_FIELDS
    }
    discovered = {provider: pair[0] for provider, pair in indexed.items()}
    aliases = {provider: pair[1] for provider, pair in indexed.items()}
    report = DriftReport(
        generated_at=generated_at.isoformat(),
        providers_evaluated=sorted(discovered),
    )
    claimed: Dict[str, Set[str]] = {provider: set() for provider in discovered}
    expectations = resiliency_expectations(parsed, patterns)
    items = _items_by_resource(servicenow, aliases) if servicenow is not None else {}
    declared = _declared_technologies(parsed) if items else {}

    for element_id in sorted(parsed.runtime):
        binding = parsed.runtime[element_id]
        resources = discovered.get(binding.provider)
        stated = {
            "elementId": element_id,
            "provider": binding.provider,
            "resourceId": binding.resource_id,
        }
        if resources is None:
            report.not_evaluated.append(
                {
                    **stated,
                    "reason": f"no {binding.provider} inventory was supplied",
                }
            )
            continue
        report.bindings_compared.append(stated)
        canonical_key = aliases[binding.provider].get(binding.key[1])
        resource = resources.get(canonical_key) if canonical_key is not None else None
        if resource is None or canonical_key is None:
            report.phantom.append(dict(stated))
            continue
        claimed[binding.provider].add(canonical_key)
        report.configuration.extend(_configuration_drift(element_id, binding, resource))
        _resiliency_drift(element_id, resource, expectations[element_id], report)
        item = items.get((binding.provider, canonical_key))
        if item is not None:
            _asset_drift(
                element_id,
                resource,
                item,
                expectations[element_id],
                declared.get(element_id, frozenset()),
                generated_at.date(),
                report,
            )

    for provider in sorted(discovered) if list_unclaimed else ():
        unclaimed = [
            resource
            for key, resource in sorted(discovered[provider].items())
            if key not in claimed[provider] and not resource.grouping
        ]
        report.shadow_total += len(unclaimed)
        room = MAX_LISTED_SHADOW - len(report.shadow)
        report.shadow.extend(resource.to_dict() for resource in unclaimed[: max(room, 0)])
    return report


def _items_by_resource(
    servicenow: Iterable[Mapping[str, Any]], aliases: Mapping[str, Mapping[str, str]]
) -> Dict[Tuple[str, str], Mapping[str, Any]]:
    """(provider, primary resource key) -> the fields of the ServiceNow item that
    names that resource by a runtime binding; the first item in the tree where two
    name one resource."""
    items: Dict[Tuple[str, str], Mapping[str, Any]] = {}
    for node in servicenow:
        fields: object = node.get("extra_fields") if is_mapping(node) else None
        if not is_mapping(fields):
            continue
        bindings: object = fields.get(_RUNTIME_BINDINGS_FIELD)
        for binding in bindings if is_json_array(bindings) else ():
            provider, _, resource_id = str(binding).partition("|")
            primary = aliases.get(provider, {}).get(resource_id.lower())
            if primary is not None:
                items.setdefault((provider, primary), fields)
    return items


def _declared_technologies(parsed: "ParsedManifest") -> Dict[str, FrozenSet[str]]:
    """Runtime node ID -> the lower-cased names of the technologies declared by
    the node and by every element that runs on it."""
    parents = parent_index(parsed.records)
    deployed_on = deployment_index(parsed.deployments)
    children: Dict[str, List[str]] = {}
    for element_id, parent in parents.items():
        if parent:
            children.setdefault(parent, []).append(element_id)
    declared: Dict[str, Set[str]] = {}
    for element_id, technologies in parsed.technologies.items():
        names = {technology.name.strip().lower() for technology in technologies}
        if not names:
            continue
        hosts = hosting_nodes(element_id, parsed.c4_levels, parents, deployed_on, children)
        for node_id in hosts or ():
            declared.setdefault(node_id, set()).update(names)
    return {node_id: frozenset(names) for node_id, names in declared.items()}


def _passed(value: object, today: date) -> Optional[str]:
    """The day ``value`` names when it is before ``today``, else None."""
    if not isinstance(value, str):
        return None
    try:
        day = date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None
    return day.isoformat() if day < today else None


def _asset_drift(
    element_id: str,
    resource: DiscoveredResource,
    item: Mapping[str, Any],
    expectation: _Expectation,
    declared: FrozenSet[str],
    today: date,
    report: DriftReport,
) -> None:
    """What the CMDB holds for a bound resource that the declaration does not
    allow for: hardware out of support, and unsupported software nobody declared."""
    for field_name, what in (
        (_HARDWARE_SUPPORT_FIELD, "end of support"),
        (_WARRANTY_FIELD, "warranty ended"),
    ):
        ended = _passed(item.get(field_name), today)
        if ended is None:
            continue
        report.resiliency_drift.append(
            {
                "kind": RESILIENCY_DRIFT_KIND,
                "elementId": element_id,
                "resourceId": resource.resource_id,
                "provider": resource.provider,
                "property": HARDWARE_SUPPORT_PROPERTY,
                "expected": IN_SUPPORT,
                "actual": f"{what} {ended}",
                "cccControlIds": [],
                "aigfControlIds": [],
                "evidenceField": f"servicenow:{field_name}",
                "severity": SEVERITY_HIGH if expectation.high else SEVERITY_MEDIUM,
                "patterns": list(expectation.patterns),
            }
        )
        # One finding for the hardware: its support ending is the graver of the two.
        break
    unsupported: object = item.get(_EOL_SOFTWARE_FIELD)
    if not isinstance(unsupported, str):
        return
    names = sorted({name.strip() for name in unsupported.split(_EOL_SOFTWARE_SEPARATOR)} - {""})
    for name in names:
        if name.lower() in declared:
            continue
        report.configuration.append(
            {
                "elementId": element_id,
                "attribute": TECHNOLOGIES_ATTRIBUTE,
                "declared": None,
                "actual": name[:MAX_ASSET_TEXT],
                "note": "installed product past its vendor support, declared by no hosted element",
            }
        )


def _resource_type_key(resource_type: str) -> str:
    """AWS types appear as ``AWS::RDS::DBInstance`` in declarations and as
    ``AWS-RDS-DBInstance`` in the connector's tree; both compare equal."""
    return resource_type.lower().replace("::", "-")


def _configuration_drift(
    element_id: str, binding: RuntimeBinding, resource: DiscoveredResource
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if binding.resource_type and (
        _resource_type_key(binding.resource_type) != _resource_type_key(resource.resource_type)
    ):
        findings.append(
            {
                "elementId": element_id,
                "attribute": "resourceType",
                "declared": binding.resource_type,
                "actual": resource.resource_type,
            }
        )
    for key, expected in binding.properties:
        if key not in resource.properties:
            findings.append(
                {
                    "elementId": element_id,
                    "attribute": f"properties.{key}",
                    "declared": expected,
                    "actual": None,
                    "note": "not reported by the provider's connector",
                }
            )
        elif resource.properties[key] != expected:
            findings.append(
                {
                    "elementId": element_id,
                    "attribute": f"properties.{key}",
                    "declared": expected,
                    "actual": resource.properties[key],
                }
            )
    return findings


def publish_metrics(report: DriftReport, source: str) -> None:
    """Audits the drift counts; the Cribl handler forwards audit events when attached."""
    _audit.log(
        "drift.report",
        source=source,
        providers=",".join(report.providers_evaluated) or "none",
        phantom=len(report.phantom),
        shadow=report.shadow_total,
        configuration=len(report.configuration),
        resiliency=len(report.resiliency_drift),
        resiliency_high=len(report.high_resiliency_drift),
        resiliency_not_observable=len(report.resiliency_not_observable),
        not_evaluated=len(report.not_evaluated),
    )


def read_inventory_json(
    path: str,
    error_cls: type[ValueError] = DriftError,
    expected_kind: str = "tree nodes",
    max_bytes: int = MAX_INVENTORY_FILE_BYTES,
) -> List[Any]:
    """Reads a bounded UTF-8 JSON array from ``path``, raising ``error_cls`` on error."""
    name = os.path.basename(path)
    if os.path.getsize(path) > max_bytes:
        raise error_cls(f"{name} exceeds the {max_bytes}-byte limit.")
    try:
        with open(path, encoding="utf-8") as handle:
            loaded: object = json.load(handle)
    except (OSError, ValueError, RecursionError) as error:
        raise error_cls(f"Could not read {name}: {sanitize_for_log(error)}") from error
    if not is_json_array(loaded):
        raise error_cls(f"{name} is not a list of {expected_kind}.")
    return loaded


def load_inventory(directory: str, providers: Sequence[str] = RUNTIME_PROVIDERS) -> Dict[str, Any]:
    """Reads the Bronze tree files present in ``directory``; absent providers are skipped.
    A file that resolves outside ``directory``, through a symlink, is refused."""
    inventory: Dict[str, Any] = {}
    for provider in providers:
        nodes = _tree_file(directory, PROVIDER_INVENTORY_FILES[provider])
        if nodes is not None:
            inventory[provider] = nodes
    return inventory


def load_servicenow_tree(directory: str) -> Optional[List[Any]]:
    """The Bronze ServiceNow tree in ``directory``, or None when the sync wrote
    none; read with the checks of ``load_inventory``."""
    return _tree_file(directory, SERVICENOW_INVENTORY_FILE)


def _tree_file(directory: str, filename: str) -> Optional[List[Any]]:
    base = os.path.realpath(directory)
    if not os.path.isdir(base):
        raise DriftError(f"{sanitize_for_log(directory)} is not a directory.")
    path = os.path.realpath(os.path.join(base, filename))
    if os.path.commonpath([base, path]) != base:
        raise DriftError(f"{filename} resolves outside the inventory directory.")
    if not os.path.isfile(path):
        return None
    return without_found_gone(read_inventory_json(path, DriftError, "tree nodes"))


def without_found_gone(records: List[Any]) -> List[Any]:
    """``records`` but those a Bronze tree keeps of components a run found
    gone, until Ardoq has deleted them (ADR 0060): they are not inventory."""
    return [record for record in records if not is_found_gone(record)]


def main(argv: Optional[Sequence[str]] = None) -> int:
    from ardoq_sync.architecture.manifest_parser import (
        ArchitectureManifestError,
        load_manifest_path,
    )
    from ardoq_sync.architecture.policy_config import PolicyConfigError
    from ardoq_sync.architecture.policy_engine import pattern_library
    from ardoq_sync.utils.timeutils import utc_now

    parser = argparse.ArgumentParser(
        description="Compare a declared architecture with discovered cloud inventory."
    )
    parser.add_argument("path", help="Manifest file or architecture repository directory")
    parser.add_argument(
        "--inventory",
        required=True,
        help=(
            "Directory holding the sync's Bronze <provider>_tree_raw.json files, and "
            "servicenow_tree_raw.json when ServiceNow is synced"
        ),
    )
    parser.add_argument(
        "--patterns", help="Reference pattern library; pattern roles raise node expectations"
    )
    parser.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="Exit 1 on phantom, shadow or configuration drift, or high resiliency drift",
    )
    args = parser.parse_args(argv)

    breaches: List[Tuple[str, str]] = []
    try:
        parsed = load_manifest_path(
            args.path, enforce_risk_policy=False, risk_breaches_out=breaches
        )
        inventory = load_inventory(args.inventory)
        servicenow = load_servicenow_tree(args.inventory)
        patterns = pattern_library(parsed, args.patterns)
    except (ArchitectureManifestError, DriftError, PolicyConfigError) as error:
        parser.error(str(error))
    report = detect_drift(parsed, inventory, utc_now(), patterns, servicenow=servicenow)
    publish_metrics(report, args.path)
    violations = [{"riskId": risk_id, "message": message} for risk_id, message in breaches]
    output = {**report.to_dict(), "riskPolicyViolations": violations}
    print(json.dumps(output, indent=2, sort_keys=True))
    return 1 if args.fail_on_drift and report.has_drift else 0


if __name__ == "__main__":
    sys.exit(main())
