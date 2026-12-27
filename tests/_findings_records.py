"""Invented policy and drift results of a small estate (ADR 0079).

Two applications the CMDB holds have a design: Payments, whose system carries
its key and whose API is bound to a virtual machine, and Orders, whose API is
deployed on the node Payments' API is deployed on. The node is bound to a
cluster of a provider whose inventory the comparison was not given. The evidence is what the
policy engine and the drift comparison sign, built by hand so that each test
says what it adds, and turned into records by the code the run stages them
with. Resources are those of ``_hosting_records``.
"""

from dataclasses import asdict
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import _hosting_records as hosting

from ardoq_sync.architecture_findings import (
    BINDINGS_COMPARED_KEY,
    RECORD_ID_PREFIX,
    RISK_ID_PREFIX,
    Bindings,
    SignedEvidence,
    drift_records,
    policy_records,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.json_types import is_json_object

PAYMENTS, ORDERS = hosting.PAYMENTS, hosting.ORDERS
WRITTEN_AT = "2026-11-01T05:30:00+00:00"
COMPARED_AT = "2026-10-31T22:00:00+00:00"
POLICY_EVIDENCE = "20261101T053000000000Z_0123456789ab"
DRIFT_EVIDENCE = "20261031T220000000000Z_ba9876543210"
POLICY_DIGEST = "a" * 64
DRIFT_DIGEST = "b" * 64
WEB = hosting.azure_id("Microsoft.Compute/virtualMachines", "pay-web")
STORE = hosting.azure_id("Microsoft.Storage/storageAccounts", "ord-store")
NODES = hosting.azure_id("Microsoft.Compute/virtualMachineScaleSets", "aks-nodes")
GONE = hosting.azure_id("Microsoft.Compute/virtualMachines", "ord-gone")
UNREAD_ARN = f"arn:aws:ecs:eu-west-1:{hosting.ACCOUNT}:service/lab/unread"
CLUSTER_ARN = f"arn:aws:eks:eu-west-1:{hosting.ACCOUNT}:cluster/shared"
NO_AWS = "no aws inventory was supplied"


def record(element_id: str) -> str:
    return f"{RECORD_ID_PREFIX}{element_id}"


def element(
    element_id: str, name: str, level: str, parent: Optional[str] = None, **extra: Any
) -> ResourceNode:
    return hosting.element(
        record(element_id), name, level, record(parent) if parent else None, **extra
    )


def stated(node: ResourceNode, **beside: Any) -> Dict[str, Any]:
    """An element as the run records it, with what its connector keeps beside the tree."""
    return {**asdict(node), **beside}


def bound(resource_id: str, provider: str = "azure") -> Dict[str, Any]:
    return {"runtime": {"provider": provider, "resourceId": resource_id}}


def risk(risk_id: str, of: Sequence[str]) -> ResourceNode:
    return ResourceNode(
        id=f"{RISK_ID_PREFIX}{risk_id}",
        name=risk_id,
        depth=1,
        source="ArchitectureAsCode",
        parent_id=f"{RISK_ID_PREFIX}register",
        resource_type="Risk",
        relationships=[(record(element_id), "Connects To") for element_id in of],
    )


def design(orders_bound: bool = True, node_bound: bool = True) -> List[object]:
    """The designs of Payments and Orders, a container of no application and
    a risk of Payments' API."""
    node = [record("node")]
    orders_api = element("ord-api", "Orders API", "Container", parent="ord")
    return [
        element("pay", "Payments Platform", "Context", dog_tag_apm=PAYMENTS),
        stated(
            element("pay-api", "Payments API", "Container", parent="pay"),
            deployedOn=node,
            **bound(WEB),
        ),
        element("ord", "Orders Platform", "Context", dog_tag_apm=ORDERS),
        stated(orders_api, deployedOn=node, **(bound(GONE) if orders_bound else {})),
        stated(
            element("node", "Shared Cluster", "DeploymentNode"),
            **(bound(CLUSTER_ARN, "aws") if node_bound else {}),
        ),
        element("lone", "Lone Worker", "Container"),
        ResourceNode(
            id=f"{RISK_ID_PREFIX}register",
            name="Risk Register",
            depth=0,
            source="ArchitectureAsCode",
            resource_type="Risk Register",
        ),
        risk("R-001", ["pay-api"]),
    ]


def bindings(designed: Optional[Sequence[object]] = None) -> Dict[str, Tuple[str, str]]:
    """The bindings the run reads of a design; of the one of this module where
    none is given."""
    held: Dict[str, Tuple[str, str]] = {}
    for node in design() if designed is None else designed:
        runtime = node.get("runtime") if is_json_object(node) else None
        if is_json_object(node) and is_json_object(runtime):
            held[str(node["id"])] = (str(runtime["provider"]), str(runtime["resourceId"]))
    return held


def binding(element_id: str, provider: str, resource_id: str) -> Dict[str, str]:
    """A binding as the comparison states it."""
    return {"elementId": element_id, "provider": provider, "resourceId": resource_id}


def all_compared(bound_to: Optional[Bindings] = None) -> List[Dict[str, str]]:
    """Every binding of ``bound_to`` as one the comparison looked at."""
    return [
        binding(record_id[len(RECORD_ID_PREFIX) :], provider, resource_id)
        for record_id, (provider, resource_id) in (
            bindings() if bound_to is None else bound_to
        ).items()
    ]


def clean_policy() -> Dict[str, Any]:
    """The evidence of a policy engine that applied a rule and found nothing."""
    return {
        "passed": True,
        "violations": [],
        "waived": [],
        "rules": [{"rule": "naming", "policyId": "P-2", "evaluated": True, "note": None}],
    }


def clean_drift(bound_to: Optional[Bindings] = None) -> Dict[str, Any]:
    """The evidence of a comparison that looked at every binding of
    ``bound_to`` and found nothing."""
    return {
        "generatedAt": COMPARED_AT,
        "providersEvaluated": ["aws", "azure"],
        BINDINGS_COMPARED_KEY: all_compared(bound_to),
    }


def violation(rule: str, severity: str, element_id: Optional[str] = None) -> Dict[str, Any]:
    held: Dict[str, Any] = {
        "rule": rule,
        "severity": severity,
        "message": f"The design breaks the rule {rule}.",
        "location": "elements.yaml",
        "cccControlIds": [],
        "aigfControlIds": [],
    }
    if element_id is not None:
        held["elementId"] = element_id
    return held


def policy_content() -> Dict[str, Any]:
    waived = {
        **violation("tls-everywhere", "high", "node"),
        "exception": {"reason": "Until the mesh", "expires": "2027-03-31", "approvedBy": "CAB"},
    }
    return {
        "runId": "20261101T060000Z-0123abcd",
        "passed": False,
        "violations": [
            violation("encryption-at-rest", "high", "pay-api"),
            violation("owner-required", "medium", "pay"),
            violation("naming", "low", "lone"),
            violation("repository-layout", "low"),
            violation("naming", "low", "removed"),
        ],
        "waived": [waived],
        "rules": [
            {"rule": "encryption-at-rest", "policyId": "P-1", "evaluated": True, "note": ""},
            {"rule": "naming", "policyId": "P-2", "evaluated": True, "note": ""},
            {"rule": "ai-controls", "policyId": "P-3", "evaluated": False, "note": "No AI"},
        ],
        "riskPolicyViolations": [{"riskId": "R-001", "message": "R-001 has no mitigation."}],
    }


def drift_content() -> Dict[str, Any]:
    return {
        "generatedAt": COMPARED_AT,
        "providersEvaluated": ["azure"],
        "notEvaluated": [{**binding("node", "aws", CLUSTER_ARN), "reason": NO_AWS}],
        BINDINGS_COMPARED_KEY: [
            binding("ord-api", "azure", GONE),
            binding("pay-api", "azure", WEB),
        ],
        "summary": {"phantom": 1, "shadow": 3},
        "phantom": [{"elementId": "ord-api", "provider": "azure", "resourceId": GONE}],
        "shadow": [
            # As a provider writes it: the comparison lower-cases both sides.
            {
                "provider": "azure",
                "resourceId": STORE.upper(),
                "name": "ord-store",
                "resourceType": "Microsoft.Storage/storageAccounts",
            },
            {"provider": "azure", "resourceId": NODES, "name": "aks-nodes"},
            {"provider": "aws", "resourceId": UNREAD_ARN, "name": "unread"},
        ],
        "configuration": [
            {"elementId": "pay-api", "attribute": "sku", "declared": "D2", "actual": "D4"},
            {
                "elementId": "pay-api",
                "attribute": "properties.adminPassword",
                "declared": "one-thing",
                "actual": "another-thing",
            },
        ],
        "resiliencyDrift": [
            {
                "elementId": "pay-api",
                "resourceId": WEB,
                "provider": "azure",
                "property": "zone_redundant",
                "expected": True,
                "actual": False,
                "severity": "high",
            }
        ],
        "resiliencyNotObservable": [
            {
                "elementId": "pay-api",
                "resourceId": WEB,
                "provider": "azure",
                "property": "backup_enabled",
                "expected": True,
                "reason": "the inventory holds no backup field",
            }
        ],
    }


def evidence(
    content: Mapping[str, Any], evidence_id: str, digest: str, signed: bool = True
) -> SignedEvidence:
    return SignedEvidence(evidence_id, digest, signed, WRITTEN_AT, content)


def staged(
    policy: Optional[Mapping[str, Any]] = None,
    drift: Optional[Mapping[str, Any]] = None,
    bound_to: Optional[Bindings] = None,
) -> List[Any]:
    """The records the run stages of the two contents, the comparison's held
    against the bindings ``bound_to``; those of this module where none is
    given."""
    return [
        *policy_records(evidence(policy or policy_content(), POLICY_EVIDENCE, POLICY_DIGEST)),
        *drift_records(
            evidence(drift or drift_content(), DRIFT_EVIDENCE, DRIFT_DIGEST),
            bindings() if bound_to is None else bound_to,
        ),
    ]


def estate(
    findings: Optional[Sequence[Any]] = None, designed: Optional[Sequence[object]] = None
) -> Dict[str, List[object]]:
    """The estate by source, with the findings among the design's records."""
    held = staged(bound_to=bindings(designed)) if findings is None else list(findings)
    return {
        "ServiceNow": [*hosting.cmdb()],
        "Azure": [*hosting.azure_estate()],
        "AWS": [*hosting.aws_estate()],
        "ArchitectureAsCode": [*(design() if designed is None else designed), *held],
    }


PUBLISHED_ELEMENT = "pay-gate"
# Two applications a design alone declares, in the estate of both back ends.
REFUNDS, RETURNS = "APM00775", "APM00776"


def published_resources() -> List[ResourceNode]:
    """What the two applications run on, as the tag of each record says."""
    return [
        hosting.azure("ref-store", "Microsoft.Storage/storageAccounts", dog_tag_apm=REFUNDS),
        hosting.azure("ret-web", "Microsoft.Compute/virtualMachines", dog_tag_apm=RETURNS),
    ]


def partly_bound() -> List[object]:
    """Refunds binds nothing of its own, and the design of a platform binds a
    node to its store. Returns binds one part of itself and leaves another
    bound to nothing and deployed nowhere, and a part outside its system states
    its key alone and is deployed on a node bound to nothing."""
    return [
        element("ref", "Refunds", "Context", dog_tag_apm=REFUNDS),
        element("ref-api", "Refunds API", "Container", parent="ref"),
        stated(
            element("ref-host", "Refunds Host", "InfrastructureNode"),
            **bound(hosting.azure_id("Microsoft.Storage/storageAccounts", "ref-store")),
        ),
        element("ret", "Returns", "Context", dog_tag_apm=RETURNS),
        stated(
            element("ret-api", "Returns API", "Container", parent="ret"),
            **bound(hosting.azure_id("Microsoft.Compute/virtualMachines", "ret-web")),
        ),
        element("ret-new", "Returns New", "Container", parent="ret"),
        stated(
            element("ret-far", "Returns Far", "Container", dog_tag_apm=RETURNS),
            deployedOn=[record("ret-bare")],
        ),
        element("ret-bare", "Returns Bare", "InfrastructureNode"),
    ]


def published(system: str = "aac-pay") -> List[object]:
    """What the estate of the tests on both back ends is given: one more part
    of the system ``system`` of ``_hosting_records.design``, the designs of
    ``partly_bound`` and the findings
    of both engines on it, on resources of that estate and on what nothing
    read, so that each of the three views holds rows on either back end."""
    # Bound to nothing in the design's records: a binding makes the element one
    # entity with its resource, and the other cases of that estate hold them
    # apart. What the findings are held against is given beside the records: the
    # part bound to a machine the comparison looked at, and the system to a
    # cluster of a provider it was given no inventory of.
    gate = hosting.element(record(PUBLISHED_ELEMENT), "Payments Gate", "Container", parent=system)
    waived = {
        **violation("tls-everywhere", "high", PUBLISHED_ELEMENT),
        "exception": {"reason": "Until the mesh", "expires": "2027-03-31", "approvedBy": "CAB"},
    }
    policy = {
        "runId": "20261101T060000Z-0123abcd",
        "passed": False,
        "violations": [
            violation("encryption-at-rest", "high", PUBLISHED_ELEMENT),
            violation("repository-layout", "low"),
            violation("naming", "low", "removed"),
        ],
        "waived": [waived],
        "rules": [
            {"rule": "encryption-at-rest", "policyId": "P-1", "evaluated": True, "note": ""},
            {"rule": "ai-controls", "policyId": "P-3", "evaluated": False, "note": "No AI"},
        ],
    }
    drift = {
        "generatedAt": COMPARED_AT,
        "providersEvaluated": ["azure"],
        # The part was bound to another resource when the two were compared.
        "notEvaluated": [{**binding(PUBLISHED_ELEMENT, "aws", CLUSTER_ARN), "reason": NO_AWS}],
        BINDINGS_COMPARED_KEY: [binding(PUBLISHED_ELEMENT, "azure", WEB)],
        "shadow": [
            {"provider": "azure", "resourceId": STORE.upper(), "name": "ord-store"},
            {"provider": "aws", "resourceId": UNREAD_ARN, "name": "unread"},
        ],
        "resiliencyDrift": [
            {
                "elementId": PUBLISHED_ELEMENT,
                "resourceId": WEB,
                "provider": "azure",
                "property": "zone_redundant",
                "expected": True,
                "actual": False,
                "severity": "high",
            }
        ],
    }
    bound_to = {
        record(PUBLISHED_ELEMENT): ("azure", WEB),
        system: ("aws", CLUSTER_ARN),
    }
    return [gate, *partly_bound(), *staged(policy, drift, bound_to)]
