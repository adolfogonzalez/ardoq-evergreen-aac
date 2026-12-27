"""Domain data access for the API.

``DataSource`` is what the routers read. ``ServiceData.seeded`` serves
development and tests from in-memory records; ``UnityCatalogData``
(``unity_catalog_data.py``) serves production from the Unity Catalog views
(ADR 0008).
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import AbstractSet, Any, Dict, Iterable, List, Mapping, Optional, Protocol, Tuple

from ardoq_sync.api.core.querying import InMemoryRepository, OffsetRepository, Repository
from ardoq_sync.api.service import source_catalog
from ardoq_sync.api.service.evidence_summary import (
    ARCHITECTURE_POLICY_CATEGORY,
    THREAT_INTEL_CATEGORY,
)
from ardoq_sync.api.service.review_pack_seed import seeded_sections
from ardoq_sync.architecture.ardoq_blueprint import requirement_for
from ardoq_sync.architecture.ardoq_judgement import (
    EVIDENCE_CATEGORY,
    EVIDENCE_SOURCE,
    judge_reports,
    status_counts,
    summarise,
    unconfigured_workspace,
)
from ardoq_sync.architecture.ardoq_use_cases import EXPECTED_REPORT_NAMES
from ardoq_sync.store.evidence import EvidenceError, build_envelope, verify_envelope
from ardoq_sync.utils.json_types import is_json_array, is_json_object

SEEDED_SOURCE_IDS = ("azure", "aws", "gcp", "github", "entrio", "architecture_as_code")
# The evidence category of an Ardoq readiness result (ADR 0031).
READINESS_CATEGORY = EVIDENCE_CATEGORY


def decode_envelope(text: Any, expected_category: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The envelope ``text`` holds, or None when its digest or category does not match."""
    try:
        envelope = json.loads(text) if isinstance(text, str) else None
        if not is_json_object(envelope):
            return None
        verify_envelope(envelope, expected_category=expected_category)
    except (ValueError, EvidenceError):
        return None
    return envelope


def as_published(envelope: Optional[Dict[str, Any]], signed: object) -> Optional[Dict[str, Any]]:
    """The envelope as the read model published it. ``signed`` is the read model's
    verdict: true only when the HMAC verified with the platform's signing key at
    publication. An HMAC that did not is no signature, so it is dropped and the
    envelope reads as unsigned to the API and the MCP server, which hold no key."""
    if envelope is not None and signed is not True:
        envelope.pop("hmacSha256", None)
    return envelope


# The fields of a readiness check, as the envelope and v_evidence_ardoq_readiness hold them.
_READINESS_FIELDS = ("environment", "workspace_role", "kind", "name", "status", "required")
# The fields a check's ID is the digest of: one check of a result has each.
_READINESS_KEY_FIELDS = ("environment", "workspace_role", "kind", "name")


def readiness_check_id(check: Mapping[str, Any]) -> str:
    """The SHA-256 of the check's key fields as compact JSON, null fields left out:
    what the warehouse computes with ``to_json(named_struct(...))``."""
    key = {name: check[name] for name in _READINESS_KEY_FIELDS if check.get(name) is not None}
    text = json.dumps(key, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def readiness_record(check: Mapping[str, Any]) -> Dict[str, Any]:
    """One check of an envelope as the API serves it; null fields are left out, as
    a warehouse row's are."""
    record: Dict[str, Any] = {"id": readiness_check_id(check)}
    for name in (*_READINESS_FIELDS, "message"):
        if check.get(name) is not None:
            record[name] = check[name]
    use_cases = check.get("use_cases")
    record["use_cases"] = (
        [str(case) for case in use_cases if case] if is_json_array(use_cases) else []
    )
    return record


def readiness_counts(counted: Iterable[Tuple[Any, Any, int]]) -> Dict[str, Dict[str, int]]:
    """Checks by environment and status from (environment, status, count) rows:
    every status listed for each environment, the environments in name order."""
    counts: Dict[str, Dict[str, int]] = {}
    for environment, status, checks in counted:
        if not isinstance(environment, str):
            continue
        summary = counts.setdefault(environment, status_counts(()))
        if status in summary:
            summary[status] += checks
    return dict(sorted(counts.items()))


class DataSource(Protocol):
    @property
    def sources(self) -> OffsetRepository:
        """Every known source with its counts, for offset pagination."""
        ...

    async def source_records(self) -> List[Dict[str, Any]]: ...

    def catalog(self, source_id: str) -> Optional[Repository]:
        """The source's catalog items, or None for an unknown source."""
        ...

    def backups(self, workspace_id: str) -> Repository: ...

    async def backup(self, workspace_id: str, backup_id: str) -> Optional[Dict[str, Any]]: ...

    def evidence(self) -> Repository:
        """Evidence metadata, without the envelopes."""
        ...

    async def evidence_record(
        self, evidence_id: str, categories: Optional[AbstractSet[str]] = None
    ) -> Optional[Tuple[Dict[str, Any], str]]:
        """Metadata and the envelope text exactly as stored, or None; with
        ``categories``, None too for an envelope of any other category, whose text is
        then never read."""
        ...

    async def latest_evidence(self, category: str) -> Optional[Dict[str, Any]]:
        """The newest decoded envelope of ``category`` as published (``as_published``),
        or None."""
        ...

    async def run_results(self, request_id: str) -> List[Dict[str, Any]]:
        """Per-source results of the run an API job requested."""
        ...

    async def recent_run_results(self, limit: int) -> List[Dict[str, Any]]:
        """Per-source results of the ``limit`` most recent runs, newest first by start."""
        ...

    async def environments(self) -> List[Dict[str, Any]]: ...

    def data_quality_exceptions(self) -> Repository:
        """The canonical model's bad-data findings (ADR 0023)."""
        ...

    def site_rotations(self) -> Repository:
        """Each recorded move of an application's active workloads (ADR 0033)."""
        ...

    def site_rotation_compliance(self) -> Repository:
        """Each application with where it is active and its rotation status."""
        ...

    def review_section(self, section: str) -> Optional[Repository]:
        """The rows of the view one section of a review pack reads (ADR 0078),
        by the section's name in ``ardoq_sync.review_pack.rules``; None where
        the deployment has no canonical Gold schema to read them from. Always
        read from the SQL warehouse: the Lakebase copy holds none of them."""
        ...

    async def ardoq_readiness(self) -> Optional[Dict[str, Any]]:
        """The newest Ardoq readiness result (ADR 0031): ``evidence_id``,
        ``generated_at``, ``signed`` and its ``summary`` of counts by status; None
        before any is published."""
        ...

    def ardoq_readiness_checks(self, evidence_id: str, use_case: Optional[str]) -> Repository:
        """The checks of the readiness envelope ``evidence_id``; with ``use_case``,
        only those that use case needs."""
        ...

    async def ardoq_readiness_counts(
        self, evidence_id: str, use_case: Optional[str]
    ) -> Dict[str, Dict[str, int]]:
        """How many checks of the readiness envelope ``evidence_id`` each environment
        has in each status (``readiness_counts``); with ``use_case``, only the checks
        that use case needs."""
        ...


def _seed_catalog(source_id: str, count: int, now: datetime) -> List[Dict[str, Any]]:
    types = (
        "Microsoft.Compute/virtualMachines",
        "Microsoft.Storage/storageAccounts",
        "Microsoft.Sql/servers",
        "Microsoft.Web/sites",
    )
    items: List[Dict[str, Any]] = []
    for index in range(count):
        stale = index % 17 == 0
        items.append(
            {
                "id": f"{source_id}-item-{index:05d}",
                "source_id": source_id,
                "name": f"{source_id}-resource-{index:05d}",
                "type": types[index % len(types)],
                "region": ("westeurope", "eastus", "northeurope")[index % 3],
                "content_hash": f"{(index * 2654435761) % 2**64:016x}",
                "last_seen_at": now
                - timedelta(hours=(7 * 24 if stale else index % 6), minutes=index),
                "stale": stale,
            }
        )
    return items


def _seed_backups(workspace_id: str, now: datetime) -> List[Dict[str, Any]]:
    day = now.replace(hour=0, minute=0, second=0, microsecond=0)
    full = f"{workspace_id}_backup_full_{(day - timedelta(days=2)):%Y%m%dT%H%M%SZ}"
    backups = [
        {
            "id": full,
            "workspace_id": workspace_id,
            "kind": "full",
            "created_at": day - timedelta(days=2),
            "component_count": 240,
            "reference_count": 310,
        }
    ]
    for hours in (6, 12):
        stamp = day - timedelta(days=1) + timedelta(hours=hours)
        backups.append(
            {
                "id": f"{workspace_id}_backup_delta_{stamp:%Y%m%dT%H%M%SZ}",
                "workspace_id": workspace_id,
                "kind": "delta",
                "created_at": stamp,
                "base_backup_id": full,
                "component_count": 4,
                "reference_count": 2,
            }
        )
    return backups


def _seed_evidence(now: datetime) -> List[Tuple[Dict[str, Any], str]]:
    """Signed-looking but unsigned envelopes: three components exposed to exploited CVEs,
    and an Ardoq readiness result with one report missing."""
    objects = [
        {
            "key": f"vulnerability--cve-2026-000{i}",
            "kind": "vulnerability",
            "cveId": f"CVE-2026-000{i}",
            "attributes": {"exploitation_state": state},
        }
        for i, state in enumerate(("Wide", "Confirmed", "No Known", "Reported"), start=1)
    ]
    exposures = [
        {
            "component": component,
            "intel": f"vulnerability--cve-2026-000{i}",
            "match": "cpe",
            "matchedOn": "Log4j",
        }
        for component, i in (("portal", 1), ("billing", 2), ("search", 3), ("ledger", 4))
    ]
    contents: List[Tuple[str, str, Dict[str, Any]]] = [
        (
            THREAT_INTEL_CATEGORY,
            "ArchitectureAsCode",
            {"providers": ["GTI"], "objects": objects, "exposures": exposures},
        ),
        (
            ARCHITECTURE_POLICY_CATEGORY,
            "ArchitectureAsCode",
            {
                "passed": True,
                "violations": [],
                "riskPolicy": {"elevated": 2, "exceptionsExpiring30d": 1},
            },
        ),
        ("architecture_drift", "ArchitectureAsCode", {"summary": {"phantom": 0}}),
    ]
    # Each envelope an hour older than the next; the readiness result is the oldest.
    ages = [len(contents) - index for index in range(len(contents))]
    contents.append((READINESS_CATEGORY, EVIDENCE_SOURCE, _seed_readiness()))
    ages.append(len(contents))
    records: List[Tuple[Dict[str, Any], str]] = []
    for (category, source, content), hours in zip(contents, ages, strict=True):
        created_at = now - timedelta(hours=hours)
        envelope = build_envelope(category, source, content, created_at)
        evidence_id = f"{created_at:%Y%m%dT%H%M%S%f}Z_{envelope['sha256'][:12]}"
        record = {
            "id": evidence_id,
            "category": category,
            "source": source,
            "created_at": created_at,
            "sha256": envelope["sha256"],
            "signed": False,
        }
        records.append((record, json.dumps(envelope, indent=2, sort_keys=True)))
    return records


def _seed_readiness() -> Dict[str, Any]:
    """A readiness result: production lacks one expected report, and UAT has no OCI
    workspace configured."""
    checks = [
        *judge_reports("production", EXPECTED_REPORT_NAMES[:-1]),
        unconfigured_workspace("uat", requirement_for("oci")),
    ]
    return {
        "runId": "seeded",
        "summary": summarise(checks),
        "checks": [check.as_dict() for check in checks],
    }


def seed_rotations(now: datetime) -> List[Dict[str, Any]]:
    """Two moves of the seeded estate: a region failover whose soak was met and is
    closed, and a host rotation whose soak is still open. ``seed_rotation_evidence``
    gives each the envelope that holds it."""
    failed_over = now - timedelta(days=40)
    moved_host = now - timedelta(hours=3)
    return [
        {
            "id": hashlib.sha256(b"APM00001|REGION_FAILOVER").hexdigest(),
            "rotation_type": "REGION_FAILOVER",
            "dog_tag_apm": "APM00001",
            "enterprise_entity_id": "ee-app-billing",
            "from_site": "eu-west-1",
            "to_site": "eu-central-1",
            "site_kind": "REGION",
            "batch_id": "run-0412",
            "prior_batch_id": "run-0411",
            "observed_at": failed_over,
            "active_workload_count": 6,
            "last_confirmed_at": failed_over + timedelta(hours=30),
            "soak_duration_hours": 30.0,
            "soak_batch_count": 5,
            "soak_frozen_at": failed_over + timedelta(hours=36),
            "min_soak_hours": 4,
            "soak_met": True,
            "soak_open": False,
        },
        {
            "id": hashlib.sha256(b"APM00002|ESXI_HOST_ROTATION").hexdigest(),
            "rotation_type": "ESXI_HOST_ROTATION",
            "dog_tag_apm": "APM00002",
            "enterprise_entity_id": "ee-app-ledger",
            "from_site": "dc-north",
            "to_site": "dc-north",
            "from_unit": "esx-north-04",
            "to_unit": "esx-north-09",
            "site_kind": "DATACENTER",
            "batch_id": "run-0633",
            "prior_batch_id": "run-0632",
            "observed_at": moved_host,
            "active_workload_count": 2,
            "last_confirmed_at": moved_host,
            "soak_duration_hours": 0.0,
            "soak_batch_count": 1,
            "min_soak_hours": 4,
            "soak_met": False,
            "soak_open": True,
        },
    ]


def seed_rotation_evidence(
    rows: List[Dict[str, Any]],
) -> List[Tuple[Dict[str, Any], str]]:
    """One ``site_rotation`` envelope for each of ``rows``, holding what an
    envelope holds of a move; each row is given the ID and digest of its own."""
    held = (
        "rotation_type",
        "dog_tag_apm",
        "from_site",
        "to_site",
        "from_unit",
        "to_unit",
        "site_kind",
        "prior_batch_id",
        "active_workload_count",
        "min_soak_hours",
    )
    records: List[Tuple[Dict[str, Any], str]] = []
    for row in rows:
        created_at: datetime = row["observed_at"]
        move = {"rotation_id": row["id"], **{name: row[name] for name in held if name in row}}
        content = {
            "schema": "ardoq-sync.site_rotation/v1",
            "batch_id": row["batch_id"],
            "observed_at": created_at.isoformat(),
            "rotations": [move],
            "soak_confirmations": [],
        }
        envelope = build_envelope("site_rotation", "GoldSiteRotation", content, created_at)
        row["evidence_id"] = f"{created_at:%Y%m%dT%H%M%S%f}Z_{envelope['sha256'][:12]}"
        row["evidence_sha256"] = envelope["sha256"]
        record = {
            "id": row["evidence_id"],
            "category": "site_rotation",
            "source": "GoldSiteRotation",
            "created_at": created_at,
            "sha256": envelope["sha256"],
            "signed": False,
        }
        records.append((record, json.dumps(envelope, indent=2, sort_keys=True)))
    return records


def seed_rotation_compliance(now: datetime) -> List[Dict[str, Any]]:
    """The two seeded applications: one within its interval, one overdue."""
    first_seen = now - timedelta(days=400)
    return [
        {
            "id": "APM00001",
            "enterprise_entity_id": "ee-app-billing",
            "canonical_name": "Billing",
            "dog_tag_apm": "APM00001",
            "owner_email": "billing-owner@example.com",
            "application_criticality": "TIER_1",
            "active_sites": "eu-central-1",
            "active_site_kind": "REGION",
            "active_workload_count": 6,
            "first_observed_at": first_seen,
            "last_rotation_at": now - timedelta(days=40),
            "last_rotation_type": "REGION_FAILOVER",
            "last_rotation_soak_hours": 30.0,
            "days_since_last_rotation": 40,
            "last_host_rotation_at": now - timedelta(days=40),
            "days_since_last_host_rotation": 40,
            "has_esxi_workload": False,
            "sla_days": 90,
            "min_soak_hours": 4,
            "in_rotation_scope": True,
            "rotation_compliance_status": "COMPLIANT",
        },
        {
            "id": "APM00002",
            "enterprise_entity_id": "ee-app-ledger",
            "canonical_name": "Ledger",
            "dog_tag_apm": "APM00002",
            "owner_email": "ledger-owner@example.com",
            "application_criticality": "TIER_2",
            "active_sites": "dc-north",
            "active_hosts": "esx-north-09",
            "active_site_kind": "DATACENTER",
            "active_workload_count": 2,
            "first_observed_at": first_seen,
            "days_since_last_rotation": 400,
            "last_host_rotation_at": now - timedelta(hours=3),
            "days_since_last_host_rotation": 0,
            "has_esxi_workload": True,
            "sla_days": 180,
            "min_soak_hours": 4,
            "in_rotation_scope": True,
            "rotation_compliance_status": "OVERDUE",
        },
    ]


# What the summary of a seeded finding names, in the fields of its own.
_SEEDED_SUBJECTS: Dict[str, Dict[str, str]] = {"PHANTOM_CMDB_CI": {"subject_id": "i-0dead"}}


def _seed_exceptions() -> List[Dict[str, Any]]:
    """Findings of the kinds the canonical model reports, about the seeded estate."""
    rows = [
        (
            "MALFORMED_DOG_TAG",
            "validity",
            "MEDIUM",
            "AWS",
            "aws-i-0abc",
            "ENT-customer-api",
            "Customer API",
            "dog_tag",
            "APM12",
            "The dog-tag holds tokens that are no APMnnnnn or TRMPnnnnn key.",
            "Rewrite the dog-tag as APMnnnnn or TRMPnnnnn keys in the source.",
        ),
        (
            "PHANTOM_CMDB_CI",
            "accuracy",
            "HIGH",
            "ServiceNow",
            "servicenow-4f2a",
            "ENT-customer-platform",
            "Customer Platform",
            "runtime_resource_id",
            None,
            "The CI names aws resource i-0dead, which its connector did not discover.",
            "Retire the CI in ServiceNow or restore discovery of the resource.",
        ),
        (
            "UNALLOCATED_FINOPS_COST",
            "completeness",
            "MEDIUM",
            "ServiceNow",
            "cost-9c1",
            None,
            None,
            "allocation_method",
            None,
            "Unallocated spend of 1250.0 USD in 2026-10",
            "Tag the spend with its CI, resource or dog-tag at the source.",
        ),
        (
            "SHADOW_AI_RESOURCE",
            "accuracy",
            "HIGH",
            "AWS",
            "aws-bedrock-agent-7k2",
            "ENT-claims-triage-agent",
            "claims-triage-agent",
            "cmdb_ci",
            None,
            "ServiceNow holds no record of this discovered AI resource.",
            "Register the AI system in ServiceNow AI Control Tower or remove it.",
        ),
        (
            "UNLICENSED_SOFTWARE_EXPOSURE",
            "validity",
            "HIGH",
            "ServiceNow",
            "servicenow-7d10",
            "ENT-customer-platform",
            "Customer Platform",
            "license_compliance_status",
            "APM00042",
            "The software product has more installs than its entitlements cover.",
            "Buy the entitlements the installs need or remove the excess.",
        ),
        # Read only with intel.read: it says an entity has an exploitable weakness.
        (
            "OVERDUE_CRITICAL_VULNERABILITY",
            "timeliness",
            "HIGH",
            "ServiceNow",
            "servicenow-9b31",
            "ENT-customer-api",
            "Customer API",
            "vr_overdue_sla_count",
            "APM00042",
            "Vulnerable items are past their remediation target on a critical, exploited "
            "or tier 1 entity.",
            "Remediate the overdue vulnerable items or record an approved exception.",
        ),
        (
            "EXPIRED_VULNERABILITY_DEFERRAL",
            "validity",
            "HIGH",
            "ServiceNow",
            "servicenow-9b31",
            "ENT-customer-api",
            "Customer API",
            "vr_remediation_status",
            "APM00042",
            "A vulnerable item is still open after the date its deferral ran to.",
            "Remediate the item or have its deferral approved again.",
        ),
    ]
    records: List[Dict[str, Any]] = []
    for index, (
        code,
        dimension,
        severity,
        source,
        record,
        entity_id,
        canonical_name,
        field_name,
        dog_tag,
        summary,
        remediation,
    ) in enumerate(rows, start=1):
        entry: Dict[str, Any] = {
            "id": f"{index:064x}",
            "run_id": "20261101T060000Z-0123abcd",
            "dama_dimension": dimension,
            "severity": severity,
            "anomaly_code": code,
            "source_system": source,
            "source_record_id": record,
            "field_name": field_name,
            "issue_summary": summary,
            "remediation_action": remediation,
        }
        if entity_id is not None:
            entry["enterprise_entity_id"] = entity_id
        if canonical_name is not None:
            entry["canonical_name"] = canonical_name
        if dog_tag is not None:
            entry["dog_tag"] = dog_tag
        entry.update(_SEEDED_SUBJECTS.get(code, {}))
        records.append(entry)
    return records


@dataclass
class ServiceData:
    """In-memory data for development and tests."""

    source_repository: InMemoryRepository
    catalogs: Dict[str, InMemoryRepository]
    backup_records: Dict[str, List[Dict[str, Any]]] = field(
        default_factory=dict[str, List[Dict[str, Any]]]
    )
    evidence_records: List[Tuple[Dict[str, Any], str]] = field(
        default_factory=list[Tuple[Dict[str, Any], str]]
    )
    run_result_rows: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    environment_rows: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    exception_rows: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    rotation_rows: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    rotation_compliance_rows: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    # The rows of each section of a review pack, by the section's name (ADR 0078).
    review_rows: Dict[str, List[Dict[str, Any]]] = field(
        default_factory=dict[str, List[Dict[str, Any]]]
    )

    @property
    def sources(self) -> InMemoryRepository:
        return self.source_repository

    async def source_records(self) -> List[Dict[str, Any]]:
        return self.source_repository.all()

    def catalog(self, source_id: str) -> Optional[Repository]:
        return self.catalogs.get(source_id)

    def backups(self, workspace_id: str) -> Repository:
        return InMemoryRepository(list(self.backup_records.get(workspace_id, [])))

    async def backup(self, workspace_id: str, backup_id: str) -> Optional[Dict[str, Any]]:
        return next(
            (dict(b) for b in self.backup_records.get(workspace_id, []) if b["id"] == backup_id),
            None,
        )

    def evidence(self) -> Repository:
        return InMemoryRepository([dict(record) for record, _ in self.evidence_records])

    async def evidence_record(
        self, evidence_id: str, categories: Optional[AbstractSet[str]] = None
    ) -> Optional[Tuple[Dict[str, Any], str]]:
        return next(
            (
                (dict(record), text)
                for record, text in self.evidence_records
                if record["id"] == evidence_id
                and (categories is None or record.get("category") in categories)
            ),
            None,
        )

    async def latest_evidence(self, category: str) -> Optional[Dict[str, Any]]:
        matching = [
            (record["created_at"], text, record.get("signed"))
            for record, text in self.evidence_records
            if record["category"] == category
        ]
        if not matching:
            return None
        _, text, signed = max(matching, key=lambda item: (item[0], item[1]))
        return as_published(decode_envelope(text, category), signed)

    async def run_results(self, request_id: str) -> List[Dict[str, Any]]:
        return [dict(row) for row in self.run_result_rows if row.get("request_id") == request_id]

    async def recent_run_results(self, limit: int) -> List[Dict[str, Any]]:
        latest: Dict[str, datetime] = {}
        for row in self.run_result_rows:
            latest[row["run_id"]] = max(
                latest.get(row["run_id"], row["published_at"]), row["published_at"]
            )
        keep = set(sorted(latest, key=latest.__getitem__, reverse=True)[:limit])
        return [dict(row) for row in self.run_result_rows if row["run_id"] in keep]

    async def environments(self) -> List[Dict[str, Any]]:
        return [dict(row) for row in self.environment_rows]

    def data_quality_exceptions(self) -> Repository:
        return InMemoryRepository([dict(row) for row in self.exception_rows])

    def site_rotations(self) -> Repository:
        return InMemoryRepository([dict(row) for row in self.rotation_rows])

    def site_rotation_compliance(self) -> Repository:
        return InMemoryRepository([dict(row) for row in self.rotation_compliance_rows])

    def review_section(self, section: str) -> Optional[Repository]:
        return InMemoryRepository(self.review_rows.get(section, []))

    def _latest_readiness(self) -> Optional[Tuple[Dict[str, Any], List[Dict[str, Any]]]]:
        """The newest readiness evidence and its checks, flattened as the view
        flattens them; an envelope whose digest does not match has none."""
        matching = [
            (record, text)
            for record, text in self.evidence_records
            if record["category"] == READINESS_CATEGORY
        ]
        if not matching:
            return None
        record, text = max(matching, key=lambda item: (item[0]["created_at"], item[0]["id"]))
        envelope = decode_envelope(text, READINESS_CATEGORY)
        content = envelope.get("content") if envelope else None
        checks = content.get("checks") if is_json_object(content) else None
        rows = (
            [readiness_record(check) for check in checks if is_json_object(check)]
            if is_json_array(checks)
            else []
        )
        result = {
            "evidence_id": record["id"],
            "generated_at": record["created_at"],
            "signed": bool(record.get("signed")),
            "summary": status_counts([row.get("status") for row in rows]),
        }
        return result, rows

    async def ardoq_readiness(self) -> Optional[Dict[str, Any]]:
        latest = self._latest_readiness()
        return latest[0] if latest else None

    def ardoq_readiness_checks(self, evidence_id: str, use_case: Optional[str]) -> Repository:
        latest = self._latest_readiness()
        if latest is None or latest[0]["evidence_id"] != evidence_id:
            return InMemoryRepository([])
        return InMemoryRepository(
            [row for row in latest[1] if use_case is None or use_case in row["use_cases"]]
        )

    async def ardoq_readiness_counts(
        self, evidence_id: str, use_case: Optional[str]
    ) -> Dict[str, Dict[str, int]]:
        latest = self._latest_readiness()
        if latest is None or latest[0]["evidence_id"] != evidence_id:
            return {}
        return readiness_counts(
            (row.get("environment"), row.get("status"), 1)
            for row in latest[1]
            if use_case is None or use_case in row["use_cases"]
        )

    @classmethod
    def seeded(cls, catalog_items_per_source: int = 250) -> "ServiceData":
        now = datetime.now(timezone.utc)
        rotations = seed_rotations(now)
        catalogs = {
            source_id: InMemoryRepository(_seed_catalog(source_id, catalog_items_per_source, now))
            for source_id in SEEDED_SOURCE_IDS
        }
        sources: List[Dict[str, Any]] = []
        for source_id in SEEDED_SOURCE_IDS:
            source = source_catalog.by_id(source_id)
            if source is None:
                raise KeyError(source_id)
            records = catalogs[source_id].all()
            sources.append(
                {
                    **source_catalog.metadata(source),
                    "enabled": True,
                    "catalog_item_count": len(records),
                    "stale_item_count": sum(1 for r in records if r["stale"]),
                }
            )
        return cls(
            source_repository=InMemoryRepository(sources),
            catalogs=catalogs,
            backup_records={
                ws: _seed_backups(ws, now) for ws in ("ws-cloud-inventory", "ws-architecture")
            },
            evidence_records=[*_seed_evidence(now), *seed_rotation_evidence(rotations)],
            exception_rows=_seed_exceptions(),
            rotation_rows=rotations,
            rotation_compliance_rows=seed_rotation_compliance(now),
            review_rows=seeded_sections(),
            environment_rows=[
                {
                    "id": 4,
                    "label": "PROD",
                    "role": "primary",
                    "host": "prod.ardoq.example",
                    "drift_status": "in_sync",
                    "last_push_at": now - timedelta(hours=2),
                },
                {
                    "id": 3,
                    "label": "UAT",
                    "role": "secondary",
                    "host": "uat.ardoq.example",
                    "drift_status": "drifted",
                    "last_push_at": now - timedelta(days=1),
                },
            ],
        )
