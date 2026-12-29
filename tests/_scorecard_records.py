"""An invented estate with products of every cloud and of VMware, whose records
state their capabilities as the connectors do, and the scorecards the sync's own
code makes of it (ADR 0090).

Alpha runs products on all five; Beta runs one whose capabilities nobody looks
for; Gamma runs nothing; Delta came to the CMDB after the scoring; one bucket is
tagged with a key no application holds."""

from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence

import _hosting_records as hosting
from _flow_records import application

from ardoq_sync.architecture.product_capabilities import CapabilityLibrary, load_library
from ardoq_sync.architecture.scorecard import packaged_rule_book
from ardoq_sync.connectors.architecture_scorecard import described_by, scorecard_tree
from ardoq_sync.models import ResourceNode

ALPHA, BETA, GAMMA, DELTA = "Alpha", "Beta", "Gamma", "Delta"
KEYS: Mapping[str, str] = {
    ALPHA: "APM00861",
    BETA: "APM00862",
    GAMMA: "APM00863",
    DELTA: "APM00864",
}
STRAY_KEY = "APM00869"
SCORES = "ArchitectureScorecard"
SCORED_AT = "2026-12-29T06:00:00+00:00"
EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "product-reference-architectures"

BUCKET, QUEUE = "AWS-S3-Bucket", "AWS-SQS-Queue"
STORAGE_ACCOUNT, MACHINE = "microsoft.storage/storageaccounts", "microsoft.compute/virtualmachines"
GOOGLE_BUCKET, ORACLE_BUCKET = "storage.googleapis.com/Bucket", "Bucket"
VIRTUAL_MACHINE = "VMwareVirtualMachine"

VERSIONED: Mapping[str, Any] = {"VersioningConfiguration": {"Status": "Enabled"}}


def library() -> CapabilityLibrary:
    return load_library(str(EXAMPLES))


def thing(
    source: str, name: str, kind: str, document: object, key: str = KEYS[ALPHA], **extra: Any
) -> ResourceNode:
    """A resource with what its connector states from its document."""
    stated: Dict[str, Any] = {**library().stated(source, kind, document)}
    record = f"{source.lower()}-{name}"
    return hosting.cloud(source, record, name, kind, dog_tag_apm=key, **stated, **extra)


def clouds() -> Dict[str, List[ResourceNode]]:
    return {
        "AWS": [
            thing("AWS", "alpha-orders", BUCKET, VERSIONED),
            thing("AWS", "alpha-logs", BUCKET, {"BucketName": "alpha-logs"}),
            # Its document could not be read, so it states nothing.
            thing("AWS", "alpha-unread", BUCKET, None),
            thing("AWS", "alpha-work", QUEUE, {"QueueName": "alpha-work"}),
            thing("AWS", "stray-files", BUCKET, VERSIONED, STRAY_KEY),
        ],
        "Azure": [
            thing("Azure", "alphastore", STORAGE_ACCOUNT, {"supportsHttpsTrafficOnly": True}),
            thing("Azure", "beta-vm", MACHINE, {"hardwareProfile": {}}, KEYS[BETA]),
        ],
        "GCP": [thing("GCP", "alpha-data", GOOGLE_BUCKET, {"versioning": {"enabled": True}})],
        "OCI": [thing("OCI", "alpha-archive", ORACLE_BUCKET, {"versioning": "Disabled"})],
        "VMware": [
            thing("VMware", "alpha-01", VIRTUAL_MACHINE, {"cpu": {"hot_add_enabled": True}})
        ],
    }


def cmdb() -> List[ResourceNode]:
    return [application(name.lower(), key, name) for name, key in KEYS.items()]


def scored(trees: Mapping[str, Sequence[ResourceNode]]) -> List[ResourceNode]:
    """The scorecards the run makes of ``trees``."""
    return scorecard_tree(packaged_rule_book(), trees, described_by(library()), SCORED_AT)


def estate() -> Dict[str, List[ResourceNode]]:
    trees = {"ServiceNow": cmdb(), **clouds()}
    known = [node for node in trees["ServiceNow"] if node.name != DELTA]
    return {**trees, SCORES: scored({**trees, "ServiceNow": known})}
