"""A seeded estate published on a back end, for the tests that run on both (ADR 0058).

``Published`` runs what a deployment runs, on whichever back end it is given: a
run of one record, four sync runs of one estate through the five canonical tasks
chained as the canonical job chains them, a start of the job with nothing staged,
the reads the engine makes of the canonical layer, then the catalogue, twice, and
the API's read model through their own publishers.

The estate is put together from the fixtures of the unit tests and seeded so that
every statement the package holds is sent and every measure has something to
measure: exposures and a source whose exposures are gone, costs with a forecast,
AI governance, asset life cycle, vulnerable items, elements bound to a pattern, a
workload that moves to another site, stays a run and moves back, one that never
moves, a CMDB item that becomes one entity with its cloud record, a record that
goes stale, a catalogue source that empties, the security findings of four
clouds, ServiceNow records stamped with the names of the name exchange
(ADR 0059), two AWS networks peered across environments, a subnet with its
route table, rule set and private endpoint, a DNS zone and a workload as the
network model stamps them (ADR 0060), a VMware estate as Azure Migrate
discovered it, with its guests, their software and the dependencies between
its servers (ADR 0064), and the architecture decisions of ServiceNow and of a
design (ADR 0084).

Nothing here is a credential: the signing key is a constant of the tests.
"""

import dataclasses
import json
import logging
from datetime import date, datetime, timedelta
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    cast,
)

import _build_records as build_records
import _cloud_flow_records as cloud_flow_records
import _decision_records as decision_records
import _findings_records as findings_records
import _flow_records as flow_records
import _hosting_records as hosting_records
import _library_records as library_records
import _scorecard_records as scorecard_records
import test_canonical_ai_governance as ai_fixtures
import test_canonical_cloud_network_views as network_fixtures
import test_canonical_exposure_and_assets as asset_fixtures
import test_canonical_messaging_views as messaging_fixtures
import test_messaging as messaging_sources
import test_security_findings as finding_fixtures
from _sqlbackends import SqlBackend
from _testsupport import make_node
from test_canonical_design_consistency_views import design_tree
from test_canonical_finops import cost
from test_canonical_name_normalisation import named_records
from test_canonical_resolution_scenarios import START, run_id
from test_canonical_security_findings_views import (
    LOG,
    ON,
    WITH_A_LOW_ONE,
    finding,
    gold_tasks,
    read_tree,
)
from test_canonical_servicenow import cloud, snow
from test_canonical_vmware_guest_views import with_export
from test_sql_databricks_dialect import sample_envelopes

from ardoq_sync import azure_migrate_fields as migrate_names
from ardoq_sync.architecture import cloud_network_catalogue as network_names
from ardoq_sync.architecture import scorecard_fields
from ardoq_sync.canonical.identity_clustering import SINGLETON_RULE, Resolution
from ardoq_sync.canonical.identity_resolution import IdentityResolver
from ardoq_sync.canonical.identity_tables import CANONICAL_ENTITY_TABLE
from ardoq_sync.canonical.orchestrator import CanonicalPipelineOrchestrator
from ardoq_sync.canonical.site_rotation import SiteRotationLedger
from ardoq_sync.canonical.site_rotation_views import VIEW_COMPLIANCE
from ardoq_sync.config import Config
from ardoq_sync.entrio.client import EntrioApiClient
from ardoq_sync.entrio.lifecycle import ENTRIO_NOTE
from ardoq_sync.entrio.portfolio import PortfolioRow
from ardoq_sync.masking.pseudonyms import Pseudonymizer
from ardoq_sync.masking.views import ViewMasking
from ardoq_sync.models import ResourceNode
from ardoq_sync.read_surface import TABLE_EVIDENCE
from ardoq_sync.registries import RegistryManager
from ardoq_sync.security_findings.attach import with_findings
from ardoq_sync.store.evidence import build_envelope
from ardoq_sync.store.masking_record import TABLE_MASKING_RECORD, MaskingRecord, MaskingSetting
from ardoq_sync.store.read_model_tables import table_columns
from ardoq_sync.store.uc_semantics import (
    KEYS_PROPERTY_READ,
    Relation,
    UnityCatalogSemantics,
    evolve_table,
)
from ardoq_sync.sync.entrio_enrichment import EntrioEnrichment
from ardoq_sync.sync.merged_model import (
    VIEW_ENTITIES,
    VIEW_ENTITY_RECORDS,
    MergedModel,
    ModelRead,
)
from ardoq_sync.sync.multi_client import EnvironmentStatus
from ardoq_sync.sync.read_model import ReadModelPublisher
from ardoq_sync.sync.rotation_posture import RotationPosture
from ardoq_sync.sync.unity_catalog import UnityCatalogPublisher

SIGNING_KEY = "k" * 32
# The masking key of the estate and of the masked cases, no deployment's. On a
# warehouse the masked cases write it into the functions where a deployment's
# read theirs with ``secret()``, so the run makes no secret scope.
MASKING_KEY = bytes(range(32))
MASKING = ViewMasking("ardoq-test-scope", "ardoq-test-key", "ardoq-test-nobody")
STEPS = 4
# The application whose workload moves from one region to the other between the runs.
ROTATING_APPLICATION = "APM00007"
SITES = ("eu-west-1", "eu-central-1")
# Where the workload runs in each run: it moves, stays for a run, which confirms
# the soak, and moves back, which freezes it.
SITE_OF_RUN = (SITES[0], SITES[1], SITES[1], SITES[0])
# The day of each run, counted from the first. The last comes a week after the
# others, so a record the second run no longer returned is stale by then.
RUN_DAYS = (0, 1, 2, 9)


# A server web-01 called when last read, which no export names any more.
KEPT_CALL_RECORD = "vmware-vm-50063baa-aaaa-bbbb-cccc-c0ae87309b4f"
KEPT_CALL_DAY = "2026-11-30"
# A run the day before the first, of one record alone: the driver assigns nothing
# in it, and every record keeps or mints its own ID.
PRELUDE_DAY = -1


def run_of(step: int) -> str:
    """The ID of sync run ``step``."""
    return run_id(RUN_DAYS[step])


# The application the resources with findings are tagged with.
FINDINGS_APPLICATION = "APM00042"
FINDINGS_DAY = date(2026, 12, 18)
EXPOSED_RECORD = "aws-i-0abc"
BACKUP_ID = "backup-2"
CATALOGUE_SOURCES = ("AWS", "Azure")
# A source whose catalogue held an item in the run before the newest and holds
# none in the newest.
EMPTIED_SOURCE = "GCP"
STALE_ITEM = "i-gone"
REQUESTS = tuple(f"req-{step}" for step in range(STEPS))
SCORED_APPLICATION = "APM00001"
# An application whose workload never leaves its site.
SETTLED_APPLICATION = "APM00008"
BOUND_TO_ITS_WORKLOAD: Mapping[str, Any] = {
    "runtime_bindings": ["aws|i-w2"],
    "runtime_provider": "aws",
    "runtime_resource_id": "i-w2",
}
# The rack the CMDB names for that workload's server: a name longer than a
# unit's limit, with a host name across it, so that the statement that cuts a
# unit between two words cuts one on either back end (ADR 0068). No cloud
# record of the workload names a unit, so the CMDB's is the entity's.
LONG_RACK = f"{'row ' * 62}rack-web01.corp.example.com cage 4"
PATTERN = "PAT-WEB"
# Keys no other record of the estate carries: one designed, one running.
DESIGNED_NOT_RUNNING = "APM09901"
RUNNING_UNDESIGNED = "APM09902"
CONFORMANCE = ("Compliant", "Non-Compliant", "Exempt")


def other_cloud(
    provider: str, source: str, identity: Mapping[str, str], record: object, step: int
) -> List[ResourceNode]:
    """A cloud other than AWS as its connector hands it to the run: one resource,
    and the finding its security service reports on it."""
    tree = [
        make_node(f"{provider}-root", f"{source} root", 0, source, resource_type=f"{source}Root"),
        make_node(
            f"{provider}-res",
            f"{provider}-resource",
            2,
            source,
            parent_id=f"{provider}-root",
            resource_type=f"{provider}-thing",
            extra_fields={**identity, "dog_tag_apm": FINDINGS_APPLICATION},
        ),
    ]
    today = FINDINGS_DAY + timedelta(days=step)
    return with_findings(provider, tree, ON, LOG, lambda mapping: [record], today=today)


def with_objectives(design: List[object]) -> List[object]:
    """The design with the recovery objectives its application requires, the
    one a part of it requires, and what the node says it provides: a time or
    a point that is no whole number of minutes is no objective, and is shown
    as it was written."""
    stated: Dict[str, Dict[str, Any]] = {
        "aac-pay": {"rtoMinutes": 30, "rpoMinutes": 5, "tier": "1"},
        "aac-api": {"rtoMinutes": 60},
        "aac-node": {"rtoMinutes": 15, "rpoMinutes": "soon"},
        "aac-lone": {"rtoMinutes": "an hour"},
    }
    held: List[object] = []
    for item in design:
        if isinstance(item, ResourceNode):
            item.nfr_requirements = dict(stated.get(item.id, {}))
            held.append(item)
        else:
            record: Dict[str, Any] = dict(cast(Dict[str, Any], item))
            record["nfr_requirements"] = dict(stated.get(str(record.get("id")), {}))
            held.append(record)
    return held


def patterned() -> List[ResourceNode]:
    """Three elements of the architecture repository bound to one pattern, one of
    each conformance."""
    return [
        ResourceNode(
            id=f"aac-pattern-{index}",
            name=f"Pattern element {index}",
            depth=2,
            source="ArchitectureAsCode",
            resource_type="web app",
            c4_level="Container",
            pattern_id=PATTERN,
            pattern_role="frontend",
            pattern_conformance=conformance,
        )
        for index, conformance in enumerate(CONFORMANCE)
    ]


# A network of each kind the view of the network model names: two networks of
# two environments peered, a subnet with its route table, rule set and private
# endpoint, a DNS zone and a workload.
NETWORK: Dict[str, Dict[str, Any]] = {
    **network_fixtures.NETWORK,
    "vpc-b": {"kind": network_names.KIND_NETWORK, "ranges": ["10.2.0.0/16"]},
    "rtb-app": {
        "kind": network_names.KIND_ROUTE_TABLE,
        "network": "vpc-a",
        "serves": ["subnet-app"],
        "routes": [
            {"destination": "10.2.0.0/16", "hop": network_names.HOP_PEERING, "via": "pcx-1"},
            {"destination": "0.0.0.0/0", "hop": network_names.GATEWAY_INTERNET, "via": "igw-1"},
        ],
        "route_count": 2,
    },
    "igw-1": {
        "kind": network_names.KIND_GATEWAY,
        "gateway": network_names.GATEWAY_INTERNET,
        "network": "vpc-a",
    },
    "pcx-1": {
        "kind": network_names.KIND_PEERING,
        "joins": ["vpc-a", "vpc-b"],
        "state": network_names.STATE_CONNECTED,
        "scope": network_names.SCOPE_SAME,
    },
    "acl-1": {
        "kind": network_names.KIND_RULE_SET,
        "network": "vpc-a",
        "serves": ["subnet-app"],
        "inbound": 2,
        "outbound": 1,
    },
    "vpce-1": {
        "kind": network_names.KIND_PRIVATE_ENDPOINT,
        "network": "vpc-a",
        "subnets": ["subnet-app"],
        "service": "com.amazonaws.us-east-1.s3",
    },
    "zone-1": {
        "kind": network_names.KIND_DNS_ZONE,
        "dns_name": "payments.corp.internal",
        "visibility": network_names.DNS_PRIVATE,
        "records": 4,
        "attaches": ["vpc-a"],
    },
}
NETWORK_TAGS = {"vpc-a": {"Environment": "Dev"}, "vpc-b": {"Environment": "Prod"}}


def networked() -> List[ResourceNode]:
    """The resources of an AWS tree that the network model said something of, as
    it stamps them, with no dog-tag and without the tree's root."""
    stamped = network_fixtures.tree(NETWORK, tags=NETWORK_TAGS)
    return [
        dataclasses.replace(
            node,
            id=f"net-{node.id}",
            parent_id=None,
            depth=2,
            extra_fields={k: v for k, v in node.extra_fields.items() if k != "dog_tag_apm"},
        )
        for node in stamped
        if node.parent_id and any(key.startswith("network_") for key in node.extra_fields)
    ]


def vmware_with_a_kept_call() -> List[ResourceNode]:
    """The VMware tree, in which web-01 also calls a server no export names any
    more, kept as it was last read and counted with its calls: the one row of the
    dependencies view whose ``last_read`` is not NULL."""
    nodes = list(with_export())
    for node in nodes:
        if node.name == "web-01":
            fields = node.extra_fields
            fields[migrate_names.DEPENDENCIES_FIELD] = [
                *fields[migrate_names.DEPENDENCIES_FIELD],
                {
                    "destination_record_id": KEPT_CALL_RECORD,
                    "destination_name": "old-01",
                    "destination_address": "10.0.0.12",
                    "destination_ports": "8080",
                    "source_processes": "w3wp.exe",
                    "destination_processes": None,
                    "observations": 2,
                    migrate_names.DEPENDENCY_ROW_LAST_READ: KEPT_CALL_DAY,
                },
            ]
            fields[migrate_names.DEPENDENCY_OUTBOUND_FIELD] = 2
            fields[migrate_names.DEPENDENCY_TARGETS_FIELD] = "db-01: 1433, 1434; old-01: 8080"
            fields[migrate_names.DEPENDENCY_PORTS_FIELD] = "443, 1433, 1434, 8080"
    return nodes


def noted(records: List[ResourceNode]) -> List[ResourceNode]:
    """``records``, the first with Entrio's note on its dates."""
    first = records[0]
    note = {ENTRIO_NOTE: "Dates estimated from the vendor's notice"}
    return [dataclasses.replace(first, extra_fields={**first.extra_fields, **note}), *records[1:]]


# What gives the sensitive columns no other record fills a value to be read
# masked over: who owns a record, a serial number, the zone a workload runs in,
# the ESXi host of a machine that moves to another, and what Azure says of a
# namespace's access rules, pairing, application groups and schemas.
OWNER = "owner@example.com"
SERIAL_NUMBER = "SN-4471-0092"
HOSTED_APPLICATION = "APM00009"
DATACENTER = "DC1"
HOST_OF_RUN = ("esx-01.corp (host-11)", "esx-02.corp (host-12)", "esx-02.corp (host-12)")


def owned(records: Sequence[object]) -> List[object]:
    """``records``, each node naming its owner, and each application whether
    the architecture decisions were read (ADR 0084)."""
    return [
        dataclasses.replace(record, extra_fields={**record.extra_fields, "owner_email": OWNER})
        if isinstance(record, ResourceNode)
        else record
        for record in decision_records.told(records)
    ]


def serialled(records: Sequence[object]) -> List[object]:
    """``records``, the first node that bears an asset tag bearing a serial number too."""
    tagged = next(
        record
        for record in records
        if isinstance(record, ResourceNode) and record.extra_fields.get("asset_tag")
    )
    serial = {**tagged.extra_fields, "serial_number": SERIAL_NUMBER}
    return [
        dataclasses.replace(tagged, extra_fields=serial) if record is tagged else record
        for record in records
    ]


def hosted_machine(step: int) -> ResourceNode:
    """A virtual machine vCenter reports, on one ESXi host in the first run and
    on another of the same datacenter from the second."""
    host = HOST_OF_RUN[min(step, len(HOST_OF_RUN) - 1)]
    return ResourceNode(
        id="vmware-vm-hosted",
        name="vm-hosted",
        depth=3,
        source="VMware",
        resource_type="VMwareVirtualMachine",
        extra_fields={
            "vmware_id": "vm-hosted",
            "dog_tag_apm": HOSTED_APPLICATION,
            "active_state": "ACTIVE",
            "hosting_site": DATACENTER,
            "hosting_unit": f"cluster-a/{host}",
        },
    )


def azure_messaging() -> List[ResourceNode]:
    """The Event Hubs and Service Bus namespaces of one subscription as the
    Azure source stages them, the first in a tier that has application groups."""
    listings = messaging_sources.arm_listings()
    hubs = messaging_sources.HUBS
    listings[messaging_sources.HUBS_LISTING][0]["sku"] = {
        "name": "Premium",
        "tier": "Premium",
        "capacity": 1,
    }
    listings[f"{hubs}/applicationGroups"] = [
        {"name": "billing", "properties": {"policies": [{"name": "slow"}, {"name": "burst"}]}}
    ]
    nodes, _, _ = messaging_sources.azure_tree(listings)
    return list(nodes.values())


def settled_workload() -> ResourceNode:
    return cloud(
        "w2",
        "i-w2",
        dog_tag_apm=SETTLED_APPLICATION,
        active_state="active",
        hosting_site=SITES[0],
    )


def estate(step: int) -> Dict[str, List[object]]:
    """What every source returns in sync run ``step``."""
    settled = [
        settled_workload(),
        snow(
            "app-w2",
            "BusinessApplication",
            dog_tag_apm=SETTLED_APPLICATION,
            csdm_class="Business Application",
            application_criticality="TIER_1",
        ),
        # The CMDB's item for that workload. From the second run on it names the
        # resource it runs as, the cloud's own record bears it out, and the two,
        # entities of their own until then, become one.
        snow(
            "ci-w2",
            "cmdb_ci_server",
            hosting_unit=LONG_RACK,
            **(BOUND_TO_ITS_WORKLOAD if step else {}),
        ),
    ]
    workload = cloud(
        "w1",
        "i-w1",
        dog_tag_apm=ROTATING_APPLICATION,
        active_state="active",
        hosting_site=SITE_OF_RUN[step],
        hosting_unit=f"{SITE_OF_RUN[step]}a",
    )
    hosted = snow(
        "app-w3",
        "BusinessApplication",
        dog_tag_apm=HOSTED_APPLICATION,
        csdm_class="Business Application",
        application_criticality="TIER_1",
    )
    application = snow(
        "app-w1",
        "BusinessApplication",
        dog_tag_apm=ROTATING_APPLICATION,
        csdm_class="Business Application",
        application_criticality="TIER_1",
    )
    ai, assets = ai_fixtures.estate(), asset_fixtures.estate()
    # From the second run on: one AWS finding closed and a bucket gone. The findings
    # are those of the second run's day in every later run.
    day = min(step, 1)
    aws = (
        read_tree((0, 1), WITH_A_LOW_ONE) if step == 0 else read_tree((0,), [finding(0, 0)], day=1)
    )
    # A record with neither an ID nor a name is set aside, and the quarantine view says so.
    unnamed = {"resource_type": "database"}
    # Four applications, what the products of three do on every cloud and the
    # scorecards the run made of them (ADR 0090).
    scored = scorecard_records.estate()
    return {
        "ServiceNow": owned(
            [
                *ai["ServiceNow"],
                *serialled(assets["ServiceNow"]),
                application,
                hosted,
                *settled[1:],
                # Applications, products and a discovered title as the name exchange stamps them.
                *noted(named_records()),
                # Three applications with a recorded flow and a dependency
                # between them, and the servers an address may name (ADR 0074).
                *flow_records.cmdb(),
                # Two applications whose cloud workloads were seen to call each
                # other (ADR 0080).
                *cloud_flow_records.cmdb(),
                # Three applications, and the servers the software of one is
                # installed on (ADR 0075).
                *build_records.cmdb(),
                # And one whose versions are written every way (ADR 0075).
                *build_records.lab()["ServiceNow"],
                *library_records.cmdb(),
                # The decisions that govern some of these, and one that governs
                # nothing that was read (ADR 0084).
                *decision_records.published(),
                *scored["ServiceNow"],
            ]
        ),
        # The messaging services of one region, as the source stages them with
        # the stamp's links, so that the messaging view holds rows.
        "AWS": [
            *ai["AWS"],
            *assets["AWS"],
            *aws,
            workload,
            settled[0],
            *networked(),
            *messaging_fixtures.staged(),
            # A database, a function and a cluster that report what they run (ADR 0075).
            *build_records.clouds()["AWS"],
            *build_records.lab()["AWS"],
            # Three instances, two with what the flow logs showed (ADR 0080).
            *cloud_flow_records.instances(),
            # A database whose host name AWS states (ADR 0083).
            *cloud_flow_records.stated_host()["AWS"],
            *scored["AWS"],
        ],
        "Azure": [
            *ai["Azure"],
            *build_records.clouds()["Azure"],
            unnamed,
            *other_cloud(
                "azure",
                "Azure",
                {"azure_id": finding_fixtures.AZURE_VM},
                finding_fixtures.azure_row(),
                day,
            ),
            *azure_messaging(),
            # What three applications run on, with what the exposure assessment
            # stamped on each, a managed cluster and its nodes (ADR 0076).
            *hosting_records.azure_estate(),
            # Two monitored applications and what their telemetry showed (ADR 0080).
            *cloud_flow_records.components(),
            *cloud_flow_records.stated_host()["Azure"],
            # What two applications a design alone declares run on (ADR 0079).
            *findings_records.published_resources(),
            *scored["Azure"],
        ],
        "GCP": [
            *other_cloud(
                "gcp",
                "GCP",
                {"full_name": finding_fixtures.GCP_BUCKET},
                finding_fixtures.gcp_finding(),
                day,
            ),
            *scored["GCP"],
        ],
        "OCI": [
            *other_cloud(
                "oci",
                "OCI",
                {"oci_id": finding_fixtures.OCI_BUCKET},
                finding_fixtures.oci_problem(),
                day,
            ),
            *scored["OCI"],
        ],
        # With two elements of a design and the flow a file declares between
        # them, so the declared protocol is published beside a value (ADR 0074),
        # an application declared from its system down to a component, the
        # technologies and interfaces of each element and a catalogue (ADR 0075),
        # and a part of an application deployed on a node (ADR 0076), with the
        # recovery objectives the application and the node declare (ADR 0077).
        "ArchitectureAsCode": [
            *ai["ArchitectureAsCode"],
            *patterned(),
            *flow_records.designed(),
            # A connection of a design that no flow of it crosses (ADR 0083).
            *flow_records.connected(),
            *build_records.architecture(),
            *library_records.design(),
            *build_records.lab()["ArchitectureAsCode"],
            *with_objectives(hosting_records.design("Payments")),
            # One more part of that application, and what the policy engine
            # and the drift comparison found of it and of what runs (ADR 0079).
            *findings_records.published(),
            # And the decision files of the design (ADR 0084).
            *decision_records.designed(),
        ],
        "Collibra": ai["Collibra"],
        # Three machines Azure Migrate discovered, with what is installed on
        # them and whom they call, as the VMware source hands them to the run.
        # With two machines of the applications whose flows the CMDB records,
        # one seen to call the other (ADR 0074).
        # And a machine of an application whose build is read (ADR 0075).
        "VMware": [
            *vmware_with_a_kept_call(),
            hosted_machine(step),
            *flow_records.machines(),
            *build_records.machines(),
            *scored["VMware"],
        ],
        scorecard_records.SCORES: [*scored[scorecard_records.SCORES]],
        # The repositories of that application and the workload that runs its images.
        "GitHub": [*build_records.code(), *library_records.code()],
        # An identity and the API it is granted: a permission, and no flow.
        # With three identities and the privilege each holds (ADR 0076).
        "EntraID": [*flow_records.identities(), *hosting_records.entra_estate()],
        # A cluster with what the run concluded of the cloud it stands on, and
        # a resource managed as code with the cloud resource it is (ADR 0076).
        "Kubernetes": [*build_records.cluster(), *hosting_records.cluster_estate()],
        "TerraformCloud": [*hosting_records.code_estate()],
        # The architects' designs with the record of their comparison and two
        # differences, one of each side, so both design views hold rows.
        "Lucidchart": [*design_tree({RUNNING_UNDESIGNED: 2}, planned=DESIGNED_NOT_RUNNING)],
    }


def costs() -> Dict[str, List[object]]:
    return {
        "ServiceNow": [
            cost("claims-oct", ci_sys_id="claims", actual_cost="100.25"),
            cost(
                "crm-oct",
                dog_tag_apm="APM00001",
                actual_cost="900",
                forecast_cost="950",
                rightsizing_savings_opportunity="40",
                commitment_coverage_pct="62.5",
            ),
            cost("orphan", dog_tag_apm="APM09999", actual_cost="7"),
        ]
    }


def exposures() -> Dict[str, List[Dict[str, Optional[str]]]]:
    return {
        "AWS": [
            {
                "source_record_id": EXPOSED_RECORD,
                "provider": "GTI",
                "intel_key": "GTI:vuln-1",
                "intel_kind": "vulnerability",
                "cve_id": "CVE-2026-0001",
                "exploitation_state": "Confirmed",
                "match_method": "cpe",
                "matched_on": "cpe:/a:x",
            }
        ],
        # A source that was matched and has no exposure left: its rows are cleared.
        "Azure": [],
    }


def run_results(step: int) -> List[Dict[str, Any]]:
    """What each source did in run ``step``; the breaker of one tripped in the second."""
    return [
        {
            "source_id": "AWS",
            "extracted": 10 + step,
            "upserts": 4,
            "deletes": step,
            "stale": 1,
            "breaker_tripped": False,
        },
        {
            "source_id": "Azure",
            "extracted": 20,
            "upserts": 2,
            "deletes": 0,
            "stale": 0,
            "breaker_tripped": step == 1,
        },
    ]


def _scorecard_row(columns: Sequence[Tuple[str, str]], application: str) -> Dict[str, Any]:
    row: Dict[str, Any] = {}
    for name, kind in columns:
        if name in ("run_id", "published_at"):
            continue
        if name == scorecard_fields.APPLICATION:
            row[name] = application
        else:
            row[name] = 80 if kind == "BIGINT" else f"{name} of {application}"
    return row


class EvidenceShelf:
    """An evidence store in memory, on either back end: real envelopes, named as
    the volume store names them, written once and read back. Evidence is a file
    and no statement, so it is the same shelf whatever runs the SQL."""

    def __init__(self) -> None:
        self.files: Dict[str, str] = {}
        self.now = START

    def write_evidence(
        self, category: str, source: str, content: Dict[str, Any], signing_key: Optional[str] = None
    ) -> str:
        created = self.now + timedelta(microseconds=len(self.files) + 1)
        envelope = build_envelope(category, source, content, created, signing_key)
        name = f"{created.strftime('%Y%m%dT%H%M%S%fZ')}_{envelope['sha256'][:12]}.json"
        path = f"/Volumes/evidence/{category}/{name}"
        self.files[path] = json.dumps(envelope, separators=(",", ":"), sort_keys=True)
        return path

    def read_evidence(self, path: str) -> str:
        return self.files[path]

    def list_evidence(self, since: Optional[datetime] = None) -> List[str]:
        return sorted(self.files, key=lambda path: path.rsplit("/", 1)[1])

    def ids(self, category: str) -> List[str]:
        return sorted(
            path.rsplit("/", 1)[1][: -len(".json")]
            for path in self.files
            if f"/{category}/" in path
        )


class ReadSideStore:
    """The store the two publishers are handed: the back end's volume for the files
    a warehouse reads, with the catalogue and the evidence held in memory."""

    def __init__(
        self,
        backend: SqlBackend,
        catalogues: Mapping[str, List[Dict[str, Any]]],
        shelf: EvidenceShelf,
    ) -> None:
        self._volume = backend.store
        self.dbfs_base_path = backend.store.dbfs_base_path
        self._catalogues = catalogues
        self._shelf = shelf

    def stream_catalog(self, source_name: str = "master") -> Iterator[Dict[str, Any]]:
        return iter(self._catalogues.get(source_name, []))

    def write_publish_batch(self, run_id: str, source_name: str, rows: Iterable[Any]) -> str:
        return self._volume.write_publish_batch(run_id, source_name, rows)

    def remove_publish_batch(self, run_id: str) -> None:
        self._volume.remove_publish_batch(run_id)

    def list_evidence(self, since: Optional[datetime] = None) -> List[str]:
        return self._shelf.list_evidence(since)

    def read_evidence(self, path: str) -> str:
        return self._shelf.read_evidence(path)


CATALOGUES: Mapping[str, List[Dict[str, Any]]] = {
    "AWS": [
        {"id": "i-1", "name": "web-1", "type": "AWS::EC2::Instance", "region": "eu-west-1"},
        {"id": "i-2", "name": "web-2", "type": "AWS::EC2::Instance", "region": "eu-west-2"},
        {"id": "b-1", "name": "assets", "type": "AWS::S3::Bucket", "region": "eu-west-1"},
    ],
    "Azure": [{"id": "vm-1", "name": "vm-1", "type": "virtualMachine", "region": "eastus"}],
}


BACKUPS: List[Dict[str, Any]] = [
    {
        "workspace_key": "ws-1",
        "backup_id": f"backup-{n}",
        "kind": "full" if n == 1 else "delta",
        "created_at": f"2026-11-0{n}T00:00:00+00:00",
        "base_backup_id": None if n == 1 else "backup-1",
        "component_count": 10 * n,
        "reference_count": n,
    }
    for n in (1, 2, 3)
]


def _backups_of(
    kept: Sequence[Dict[str, Any]],
) -> Callable[[Set[str]], Tuple[List[Dict[str, Any]], Set[str]]]:
    """A volume that holds ``kept``, as the publisher asks it: the backups it does
    not know yet, and the IDs of all that are there."""

    def unknown(known: Set[str]) -> Tuple[List[Dict[str, Any]], Set[str]]:
        return (
            [row for row in kept if row["backup_id"] not in known],
            {str(row["backup_id"]) for row in kept},
        )

    return unknown


def _no_entrio() -> EntrioApiClient:
    raise AssertionError("The seeded estate asks Entrio nothing.")


class Published:
    """The estate, published on ``backend`` as a deployment publishes it."""

    def __init__(self, backend: SqlBackend) -> None:
        self.backend = backend
        self.now = START
        self.shelf = EvidenceShelf()
        self.envelope_ids: Dict[str, str] = {}
        # What the engine's own reads answered, for the cases that hold them.
        self.posture: Optional[Mapping[str, Mapping[str, Any]]] = None
        self.keys_fingerprint: Optional[str] = None
        self.reanchored: List[str] = []
        self.portfolio: List[PortfolioRow] = []
        self.merged: Optional[ModelRead] = None
        # The rules the masked publisher recorded beside each envelope it masked.
        self.masked_rules = ""
        # The statements building the estate sent, before any case sent its own.
        self.built: FrozenSet[str] = frozenset()

    def clock(self) -> datetime:
        return self.now

    def build(self) -> "Published":
        logging.disable(logging.CRITICAL)
        try:
            self.prelude()
            for step in range(STEPS):
                self.sync(step)
            self.run_with_nothing_staged()
            self.read_as_the_engine_does()
            self.publish_read_side()
            self.record_the_masking()
            self.built = frozenset(self.backend.executed)
        finally:
            logging.disable(logging.NOTSET)
        return self

    def tasks(self) -> CanonicalPipelineOrchestrator:
        backend = self.backend
        return gold_tasks(
            backend.client,
            backend.store,
            backend.catalog,
            backend.schemas,
            self.clock,
            evidence=self.shelf,
            signing_key=SIGNING_KEY,
        )

    def prelude(self) -> None:
        self.now = self.shelf.now = START + timedelta(days=PRELUDE_DAY)
        outcome = self.tasks().publish(run_id(PRELUDE_DAY), {"AWS": [settled_workload()]}, {})
        assert outcome.ok, outcome

    def sync(self, step: int) -> None:
        self.now = self.shelf.now = START + timedelta(days=RUN_DAYS[step])
        outcome = self.tasks().publish(run_of(step), estate(step), exposures(), finops=costs())
        assert outcome.ok, outcome
        assert self.backend.staged() == [], self.backend.staged()

    def run_with_nothing_staged(self) -> None:
        """The job started again with no new batch: it asks which batch was
        reconciled last, finds the newest was, and runs nothing."""
        outcome = self.tasks().publish(run_id(RUN_DAYS[-1] + 1), {}, {})
        assert outcome.ok, outcome
        assert len(outcome.tasks) == 1, outcome

    def read_as_the_engine_does(self) -> None:
        """The reads the sync engine makes of the canonical layer outside the five
        tasks, each through the code that makes it."""
        backend = self.backend
        client, catalog, schemas = backend.client, backend.catalog, backend.schemas
        # A ledger with no signing key writes nothing, and asks first whether any
        # source gave a state, to say what it then misses.
        SiteRotationLedger(client, catalog, schemas).reconcile(run_of(STEPS - 1), self.now)
        self.posture = RotationPosture(
            lambda: client, Relation(catalog, schemas.gold, VIEW_COMPLIANCE)
        ).summaries()
        entity = Relation(catalog, schemas.silver_canonical, CANONICAL_ENTITY_TABLE)
        self.keys_fingerprint = UnityCatalogSemantics(client)._current(
            entity.quoted, KEYS_PROPERTY_READ
        )
        # After a split the resolver asks which of the IDs to re-anchor history
        # names as retired; none of these is, so no merge is written for them.
        resolver = IdentityResolver(
            client,
            backend.store,
            catalog,
            schemas,
            RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY,
            clock=self.clock,
        )
        resolution = Resolution()
        resolution.reanchors = [("ENT-0000000000000000", "ENT-1111111111111111", SINGLETON_RULE)]
        batch = f"canonical-reanchor-{run_of(STEPS - 1)}"
        try:
            resolver._reanchor(resolver.tables(), batch, resolution)
        finally:
            backend.store.remove_publish_batch(batch)
        self.reanchored = [str(event.retired_enterprise_id) for event in resolution.events]
        # The portfolio of names, which the name exchange reads before it writes
        # a file or asks Entrio anything. Entrio itself is never asked here.
        settings = dataclasses.replace(
            Config.current(), unity_catalog_catalog=catalog, canonical_schemas=schemas
        )
        self.portfolio = EntrioEnrichment(
            settings, backend.store, lambda: client, _no_entrio
        )._portfolio()
        # What the sync takes from the merged model before it pushes a tree.
        gold = backend.schemas.gold
        self.merged = MergedModel(
            lambda: backend.client,
            Relation(backend.catalog, gold, VIEW_ENTITY_RECORDS),
            Relation(backend.catalog, gold, VIEW_ENTITIES),
        ).read(self.now)

    def publish_read_side(self) -> None:
        backend = self.backend
        store: Any = ReadSideStore(backend, CATALOGUES, self.shelf)
        newest = run_of(STEPS - 1)
        before: Any = ReadSideStore(
            backend,
            {EMPTIED_SOURCE: [{"id": "b-9", "name": "gone", "type": "bucket", "region": "eu"}]},
            self.shelf,
        )
        earlier = UnityCatalogPublisher(
            backend.client, before, backend.catalog, backend.read_model_schema, clock=self.clock
        ).publish((EMPTIED_SOURCE,), {}, START, run_id=run_of(STEPS - 2))
        assert earlier.published == [EMPTIED_SOURCE], earlier
        catalogue = UnityCatalogPublisher(
            backend.client, store, backend.catalog, backend.read_model_schema, clock=self.clock
        )
        result = catalogue.publish(
            (*CATALOGUE_SOURCES, EMPTIED_SOURCE),
            {"AWS": {STALE_ITEM: "2026-11-01T00:00:00+00:00"}},
            START,
            ardoq_pending={"AWS": 2},
            run_id=newest,
        )
        assert sorted(result.published) == sorted((*CATALOGUE_SOURCES, EMPTIED_SOURCE)), result
        publisher = ReadModelPublisher(
            backend.client,
            store,
            backend.read_model_name(),
            clock=self.clock,
            canonical_signing_keys=(SIGNING_KEY,),
        )
        pushed = datetime(2026, 11, 1, 5, 0, tzinfo=START.tzinfo)
        sent = [
            publisher.publish_environments(
                [EnvironmentStatus(1, "production", "primary", "prod", True, False, pushed)]
            )
        ]
        for step in range(STEPS):
            run = run_of(step)
            sent.append(publisher.publish_run_results(run, REQUESTS[step], run_results(step)))
            sent.append(
                publisher.publish_enabled_sources(
                    run, ["AWS", "Azure", "GitHub"][: min(3, 2 + step)]
                )
            )
            cards = [
                _scorecard_row(scorecard_fields.READ_MODEL_SCORECARD_COLUMNS, SCORED_APPLICATION)
            ]
            failed = [
                _scorecard_row(scorecard_fields.READ_MODEL_FINDING_COLUMNS, SCORED_APPLICATION)
            ]
            # The first run fails a rule for a second application too; the views show
            # the newest run alone.
            if step == 0:
                failed.append(
                    _scorecard_row(scorecard_fields.READ_MODEL_FINDING_COLUMNS, "APM00002")
                )
            sent.append(publisher.publish_scorecards(run, cards, failed))
        # A push that failed keeps the time of the last that succeeded.
        sent.append(
            publisher.publish_environments(
                [EnvironmentStatus(1, "production", "primary", "prod", True, True, None)]
            )
        )
        for name, category, source, content in sample_envelopes():
            path = self.shelf.write_evidence(category, source, content)
            self.envelope_ids[name] = path.rsplit("/", 1)[1][: -len(".json")]
        sent.append(publisher.publish_evidence())
        # Three backups, then the first gone from the volume: retention removed it.
        for kept in (BACKUPS, BACKUPS[1:]):
            sent.append(publisher.publish_backups(_backups_of(kept)))
        assert min(sent) >= 0, sent

    def record_the_masking(self) -> None:
        """What a deployment that turns masking on sends besides its views
        (ADR 0061): the record of its masking, written and read back, and the
        masked form of each envelope published before it masked. The views stay
        unmasked; their masked rows are the masked cases' own."""
        backend = self.backend
        record = MaskingRecord(
            backend.client,
            Relation(backend.catalog, backend.read_model_schema, TABLE_MASKING_RECORD),
        )
        record.write(MaskingSetting(False))
        assert record.read() == MaskingSetting(False)
        # The columns a masked publisher gives the evidence table.
        evolve_table(
            backend.client,
            backend.catalog,
            backend.read_model_schema,
            TABLE_EVIDENCE,
            table_columns(TABLE_EVIDENCE, masked=True),
        )
        store: Any = ReadSideStore(backend, CATALOGUES, self.shelf)
        masked = ReadModelPublisher(
            backend.client,
            store,
            backend.read_model_name(),
            clock=self.clock,
            masking=MASKING,
            pseudonymizer=Pseudonymizer(MASKING_KEY),
        )
        # Every envelope is given its masked form, and those that still wait
        # are counted: none, of the rules every envelope now carries.
        assert masked._mask_earlier_evidence()  # pyright: ignore[reportPrivateUsage]
        self.masked_rules = masked._rules  # pyright: ignore[reportPrivateUsage]


def relation_names(published: Published) -> Tuple[str, str]:
    """The read model's and the Gold schema's ``<catalog>.<schema>``, as the API
    and the MCP server are configured with them."""
    backend = published.backend
    return backend.read_model_name(), f"{backend.catalog}.{backend.schemas.gold}"
