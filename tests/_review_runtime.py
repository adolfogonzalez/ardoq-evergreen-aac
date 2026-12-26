"""The offline review with two readings its own run leaves off (ADR 0076).

The review's run switches on nothing but the canonical data model, so the
exposure assessment and the reading of what a cluster stands on stay off, and
two facts of where the application runs stay unanswered in it. This is the same
run with both readings on, over the same invented estate with what they need
to conclude anything: the scale set the cluster's node names, the address and
node resource group the managed cluster reports, and what the public address
is attached to. Every record is made up, as the review's own are.
"""

import copy
from typing import Any, Dict, Tuple
from unittest.mock import patch

import _review_sources as sources
from _review_run import FLAGS_ON, ReviewRun, run_review

from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_NETWORK_EXPOSURE,
)

RUNTIME_FLAGS: Tuple[str, ...] = (
    *FLAGS_ON,
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
)
PUBLIC_ADDRESS = "203.0.113.42"
_SUBSCRIPTION = "00000000-0000-0000-0000-000000000000"
_NODE_GROUP = "MC_rg-payments-prod_aks-payments-prod_westeurope"
_NODES = (
    f"/subscriptions/{_SUBSCRIPTION}/resourceGroups/{_NODE_GROUP}/providers/"
    "Microsoft.Compute/virtualMachineScaleSets/aks-system-00000000-vmss"
)
_BALANCER = (
    f"/subscriptions/{_SUBSCRIPTION}/resourceGroups/{_NODE_GROUP}/providers/"
    "Microsoft.Network/loadBalancers/kubernetes"
)
# What Azure reports of two resources of the review besides what its records hold.
_REPORTED: Dict[str, Dict[str, Any]] = {
    "aks-payments-prod": {
        "fqdn": "aks-payments-prod.kubernetes.example.com",
        "nodeResourceGroup": _NODE_GROUP,
    },
    "pip-payments-gateway": {
        "ipConfiguration": {"id": f"{_BALANCER}/frontendIPConfigurations/payments"}
    },
}
_SCALE_SET: Dict[str, Any] = {
    "id": _NODES,
    "name": "aks-system-00000000-vmss",
    "type": "microsoft.compute/virtualmachinescalesets",
    "location": "westeurope",
    "resourceGroup": _NODE_GROUP.lower(),
    "subscriptionId": _SUBSCRIPTION,
    "tags": {"aks-managed-poolName": "system"},
    "properties": {"provisioningState": "Succeeded"},
}


def azure_with_runtime(held: Dict[str, Any]) -> Dict[str, Any]:
    """The review's Azure records with the scale set and what Azure reports
    of the cluster and the public address."""
    document = copy.deepcopy(held)
    for resource in document["resources"]:
        resource["properties"].update(_REPORTED.get(resource["name"], {}))
    document["resources"].append(copy.deepcopy(_SCALE_SET))
    return document


def run_with_runtime(keep_address: bool = True) -> ReviewRun:
    """One run of the review with the exposure assessment and the cloud links
    read. Without ``keep_address`` the run keeps no address of a public address
    resource, as the product did before it kept one."""
    recorded = sources.recorded

    def answered(source: str) -> Dict[str, Any]:
        held = recorded(source)
        return azure_with_runtime(held) if source == "azure" else held

    def no_address(value: object) -> str:
        return ""

    with patch.object(sources, "recorded", answered):
        if keep_address:
            return run_review(flags_on=RUNTIME_FLAGS)
        with patch("ardoq_sync.connectors.network_exposure_azure.public_address", no_address):
            return run_review(flags_on=RUNTIME_FLAGS)
