"""Reads of the canonical model's Gold views (ADR 0015), for the MCP tools.

Every view is read through ``UnityCatalogRepository``, which names the view with
``IDENTIFIER(:view)`` and binds every value as a parameter, so nothing a caller
sends is ever part of a statement's text. ``GoldViews.over_warehouse`` reads the
views of the configured Gold schema, through the SQL warehouse or, given the
Postgres dialect, from their copy in Lakebase (ADR 0057); ``GoldViews.seeded``
holds a few rows in memory for development and tests. All answer the same
``Query`` objects.
"""

import json
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
)

from ardoq_sync.api.core.querying import (
    FieldType,
    Filter,
    InMemoryRepository,
    Op,
    Query,
    Repository,
    SortKey,
)
from ardoq_sync.api.core.serving_switch import ServingSwitch, SwitchedRepository
from ardoq_sync.api.core.sql_dialect import DATABRICKS, Dialect
from ardoq_sync.api.service.data import (
    seed_rotation_compliance,
    seed_rotation_evidence,
    seed_rotations,
)
from ardoq_sync.api.service.site_rotations import COMPLIANCE_COLUMNS, ROTATION_COLUMNS, WithHours
from ardoq_sync.api.service.unity_catalog_data import (
    ColumnMap,
    UnityCatalogRepository,
    accepts_cancel_event,
    in_warehouse_thread,
)
from ardoq_sync.api.settings import validate_gold_schema
from ardoq_sync.canonical.ai_governance import AI_APPROVAL_STATUS, AI_ATTRIBUTES, AI_RISK_TIER
from ardoq_sync.canonical.bronze_silver import MISSING_IDENTITY
from ardoq_sync.canonical.data_quality import (
    LAYER_CLEANSE,
    VIEW_DQ_DIMENSIONS,
    VIEW_DQ_QUARANTINE,
)
from ardoq_sync.canonical.dq_dimensions import DIMENSION_COLUMNS
from ardoq_sync.canonical.exposure_and_assets import (
    ASSET_LIFECYCLE_STATE,
    COUNT_ATTRIBUTES,
    EXPOSURE_AND_ASSET_ATTRIBUTES,
    LICENSE_COMPLIANCE_STATUS,
    VR_REMEDIATION_STATUS,
)
from ardoq_sync.canonical.finops import DOG_TAG_APM, UNALLOCATED, VIEW_FINOPS_CURRENT
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_EXPOSURES_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.layout import ACTIVE, CANONICAL_ATTRIBUTES, DERIVED, NONE
from ardoq_sync.canonical.site_rotation_views import (
    DECLARED_ATTRIBUTES,
    PLACEMENT_ATTRIBUTES,
    ROTATION_ATTRIBUTES,
    VIEW_COMPLIANCE,
    VIEW_ROTATIONS_CURRENT,
)

Execute = Callable[..., List[List[Any]]]

_TEXT = FieldType.STRING
# Columns that hold a list or a map: read as JSON text and decoded here.
JSON_COLUMNS = frozenset({"contributing_sources", "attr_provenance"})


def _text(*names: str) -> Dict[str, Tuple[str, FieldType]]:
    return {name: (name, _TEXT) for name in names}


# The view holds one row per ID ever issued. A retired ID repeats the attributes of
# the entity it was merged into, so only a row whose ID is its own current ID stands
# for an entity.
OWN_ROW = "enterprise_entity_id = current_enterprise_entity_id"

ENTITY_COLUMNS: ColumnMap = {
    "id": ("enterprise_entity_id", _TEXT),
    # The status and the ID of the entity this ID is now, as the view names them.
    "record_status": ("current_record_status", _TEXT),
    "surviving_enterprise_id": ("current_enterprise_entity_id", _TEXT),
    **_text(
        "canonical_name",
        "entity_type",
        "c4_level",
        "region",
        "owner_email",
        "application_criticality",
        "data_sensitivity",
        "pattern_id",
        "pattern_role",
        "pattern_conformance",
        "exploitation_state",
        "dog_tag_apm",
        "dog_tag_trmp",
        "csdm_class",
        "csdm_domain",
        "csdm_lifecycle_stage",
        "csdm_lifecycle_status",
        "tbm_cost_pool",
        "tbm_tower",
        "tbm_sub_tower",
        "cost_center",
        *AI_ATTRIBUTES,
        *(name for name in EXPOSURE_AND_ASSET_ATTRIBUTES if name not in COUNT_ATTRIBUTES),
        *PLACEMENT_ATTRIBUTES,
    ),
    **{name: (name, FieldType.INTEGER) for name in (*COUNT_ATTRIBUTES, *DECLARED_ATTRIBUTES)},
    "inherent_risk_score": ("inherent_risk_score", FieldType.INTEGER),
    "contributing_sources": ("to_json(contributing_sources)", _TEXT),
    "attr_provenance": ("to_json(_attr_provenance)", _TEXT),
}
# What a search reads for each entity; the rest, provenance included, is read one
# entity at a time. The remediation status is read only to be filtered on: the
# search tool returns no Vulnerability Response attribute (ADR 0032).
ENTITY_SUMMARY_FIELDS = frozenset(
    {
        "id",
        "record_status",
        "canonical_name",
        "entity_type",
        "c4_level",
        "csdm_class",
        "dog_tag_apm",
        "dog_tag_trmp",
        "application_criticality",
        "owner_email",
        "region",
        "contributing_sources",
        AI_RISK_TIER,
        AI_APPROVAL_STATUS,
        LICENSE_COMPLIANCE_STATUS,
        ASSET_LIFECYCLE_STATE,
        VR_REMEDIATION_STATUS,
    }
)
ENTITY_SUMMARY_COLUMNS: ColumnMap = {
    name: column for name, column in ENTITY_COLUMNS.items() if name in ENTITY_SUMMARY_FIELDS
}
RELATIONSHIP_COLUMNS: ColumnMap = {
    "id": ("relationship_id", _TEXT),
    **_text(
        "relationship_type",
        "source_enterprise_entity_id",
        "target_enterprise_entity_id",
    ),
    "contributing_sources": ("to_json(contributing_sources)", _TEXT),
}
# The current view holds only relationships a source asserts now, and no status
# column: each one read from it is active.
RELATIONSHIP_CONSTANTS: Mapping[str, Any] = {"record_status": ACTIVE}
FINOPS_COLUMNS: ColumnMap = {
    "id": ("finops_fact_id", _TEXT),
    **_text(
        "enterprise_entity_id",
        "allocation_method",
        "source_system",
        "fiscal_period",
        "tbm_cost_pool",
        "tbm_tower",
        "cost_center",
        "currency_code",
    ),
    "is_unallocated": ("is_unallocated", FieldType.BOOLEAN),
    # Amounts stay text, as the warehouse wrote them: no rounding on the way out.
    "actual_cost": ("CAST(actual_cost AS STRING)", _TEXT),
    "budget_cost": ("CAST(budget_cost AS STRING)", _TEXT),
}
EXPOSURE_COLUMNS: ColumnMap = {
    "id": ("exposure_fact_id", _TEXT),
    **_text(
        "enterprise_entity_id",
        "source_system",
        "provider",
        "intel_key",
        "intel_kind",
        "cve_id",
        "exploitation_state",
        "match_method",
    ),
    "observed_at": ("observed_at", FieldType.DATETIME),
}
_DIMENSION_COUNTS = frozenset(
    {
        "active_entities",
        "missing_owner_entities",
        "unclassified_entities",
        "defaulted_entities",
        "quarantined_records",
    }
)
DIMENSION_SCORE_COLUMNS: ColumnMap = {
    "id": ("source_system", _TEXT),
    **{
        name: (name, FieldType.INTEGER)
        if name in _DIMENSION_COUNTS
        else (f"CAST({name} AS STRING)", _TEXT)
        for name in DIMENSION_COLUMNS
    },
    "source_system": ("source_system", _TEXT),
}
QUARANTINE_COLUMNS: ColumnMap = {
    "id": ("concat_ws('|', run_id, source_id, quarantine_layer, failure_reason)", _TEXT),
    **_text("run_id", "source_id", "quarantine_layer", "failure_reason"),
    "quarantined_record_count": ("quarantined_record_count", FieldType.INTEGER),
    "latest_quarantined_at": ("latest_quarantined_at", FieldType.DATETIME),
}


# Grouped in the store: a sum over a page of rows would be a sum of part of them.
def finops_allocation_statement(dialect: Dialect, source: str) -> str:
    """Allocated and unallocated cost per currency, read from ``source``."""
    period = dialect.named("fiscal_period")
    return (
        f"SELECT is_unallocated, currency_code, {dialect.text_of('sum(actual_cost)')}, "  # noqa: S608
        f"count(1) FROM {source} WHERE ({period} = '' OR fiscal_period = {period}) "
        "GROUP BY is_unallocated, currency_code "
        # Nulls first, as the warehouse orders them unasked and Postgres does not.
        f"ORDER BY {dialect.ordered('currency_code', FieldType.STRING)} NULLS FIRST, "
        "is_unallocated NULLS FIRST"
    )


def page(filters: Sequence[Filter], limit: int, sort: Sequence[SortKey]) -> Query:
    """A first page of ``limit`` rows; ``fetch`` returns one more when there are more."""
    return Query(filters=tuple(filters), sort=tuple(sort), limit=limit)


def decoded(row: Mapping[str, Any]) -> Dict[str, Any]:
    """``row`` with its JSON columns as lists and objects."""
    record = dict(row)
    for name in JSON_COLUMNS & set(record):
        value = record[name]
        if isinstance(value, str):
            try:
                record[name] = json.loads(value)
            except ValueError:
                record[name] = None
    return record


def _no_rows() -> Repository:
    return InMemoryRepository([])


@dataclass(frozen=True)
class GoldViews:
    """The Gold views the tools read, each as a repository."""

    entities: Repository
    # The same view, read with the summary columns only and one row per entity:
    # what a search reads. ``entities`` answers a lookup by any ID, retired or not.
    entity_summaries: Repository
    relationships: Repository
    finops: Repository
    exposures: Repository
    dimension_scores: Repository
    quarantine: Repository
    # (fiscal period, or "" for all) -> rows of unallocated, currency, total, records.
    allocation: Callable[..., List[List[Any]]]
    # Each recorded move of an application's workloads, and each application's
    # rotation status (ADR 0033), with the columns the API reads them by.
    site_rotations: Repository = field(default_factory=_no_rows)
    site_rotation_compliance: Repository = field(default_factory=_no_rows)
    # Set where two stores hold the views: it answers ``finops_allocation`` from
    # whichever of them serves (ADR 0057).
    allocation_reader: Optional[Callable[[str], Awaitable[List[Dict[str, Any]]]]] = None

    @classmethod
    def over_warehouse(
        cls, execute: Execute, gold_schema: str, dialect: Dialect = DATABRICKS
    ) -> "GoldViews":
        """The Gold views of ``gold_schema``, read by ``execute`` in ``dialect``."""
        # Quoted: a canonical schema may begin with digits. Each part was validated.
        catalog, schema = validate_gold_schema(gold_schema).split(".")

        def relation(view: str) -> str:
            return f"`{catalog}`.`{schema}`.`{view}`"

        def repository(
            view: str,
            columns: ColumnMap,
            constants: Optional[Mapping[str, Any]] = None,
            conditions: Sequence[str] = (),
        ) -> Repository:
            return UnityCatalogRepository(
                execute,
                relation(view),
                columns,
                constants=constants,
                conditions=conditions,
                dialect=dialect,
            )

        source, named = dialect.source(relation(VIEW_FINOPS_CURRENT), dialect.named("view"))
        allocation_statement = finops_allocation_statement(dialect, source)

        def allocation(
            fiscal_period: str, cancel_event: Optional[threading.Event] = None
        ) -> List[List[Any]]:
            params = {"fiscal_period": fiscal_period}
            if named:
                params = {"view": relation(VIEW_FINOPS_CURRENT), **params}
            if accepts_cancel_event(execute):
                return execute(allocation_statement, params, cancel_event=cancel_event)
            return execute(allocation_statement, params)

        return cls(
            entities=repository(VIEW_ENTITY_CURRENT, ENTITY_COLUMNS),
            entity_summaries=repository(
                VIEW_ENTITY_CURRENT, ENTITY_SUMMARY_COLUMNS, conditions=(OWN_ROW,)
            ),
            relationships=repository(
                VIEW_RELATIONSHIPS_CURRENT, RELATIONSHIP_COLUMNS, RELATIONSHIP_CONSTANTS
            ),
            finops=repository(VIEW_FINOPS_CURRENT, FINOPS_COLUMNS),
            exposures=repository(VIEW_EXPOSURES_CURRENT, EXPOSURE_COLUMNS),
            dimension_scores=repository(VIEW_DQ_DIMENSIONS, DIMENSION_SCORE_COLUMNS),
            quarantine=repository(VIEW_DQ_QUARANTINE, QUARANTINE_COLUMNS),
            allocation=allocation,
            site_rotations=WithHours(repository(VIEW_ROTATIONS_CURRENT, ROTATION_COLUMNS)),
            site_rotation_compliance=WithHours(repository(VIEW_COMPLIANCE, COMPLIANCE_COLUMNS)),
        )

    @classmethod
    def switched(
        cls, switch: ServingSwitch, lakebase: "GoldViews", warehouse: "GoldViews"
    ) -> "GoldViews":
        """The Gold views over both stores: each read is answered by the Lakebase
        copy while ``switch`` allows it and by the warehouse otherwise."""

        def both(name: str) -> Repository:
            return SwitchedRepository(switch, getattr(lakebase, name), getattr(warehouse, name))

        def allocation(fiscal_period: str) -> Awaitable[List[Dict[str, Any]]]:
            return switch.run(
                lambda: lakebase.finops_allocation(fiscal_period),
                lambda: warehouse.finops_allocation(fiscal_period),
            )

        return cls(
            entities=both("entities"),
            entity_summaries=both("entity_summaries"),
            relationships=both("relationships"),
            finops=both("finops"),
            exposures=both("exposures"),
            dimension_scores=both("dimension_scores"),
            quarantine=both("quarantine"),
            allocation=warehouse.allocation,
            site_rotations=both("site_rotations"),
            site_rotation_compliance=both("site_rotation_compliance"),
            allocation_reader=allocation,
        )

    @classmethod
    def seeded(cls) -> "GoldViews":
        """A small estate held in memory: two entities joined by one relationship,
        one exposure, one allocated and one unallocated cost."""
        finops = _seeded_finops()
        now = datetime.now(timezone.utc)
        rotations = seed_rotations(now)
        seed_rotation_evidence(rotations)

        def allocation(fiscal_period: str) -> List[List[Any]]:
            totals: Dict[Tuple[bool, str], Tuple[Decimal, int]] = {}
            for row in finops:
                if fiscal_period and row["fiscal_period"] != fiscal_period:
                    continue
                key = (bool(row["is_unallocated"]), str(row["currency_code"]))
                total, count = totals.get(key, (Decimal(0), 0))
                totals[key] = (total + Decimal(str(row["actual_cost"])), count + 1)
            return [
                [unallocated, currency, str(total), count]
                for (unallocated, currency), (total, count) in sorted(
                    totals.items(), key=lambda item: (item[0][1], item[0][0])
                )
            ]

        return cls(
            entities=InMemoryRepository(_seeded_entities()),
            entity_summaries=InMemoryRepository(
                [
                    {name: value for name, value in entity.items() if name in ENTITY_SUMMARY_FIELDS}
                    for entity in _seeded_entities()
                ]
            ),
            relationships=InMemoryRepository(_SEEDED_RELATIONSHIPS),
            finops=InMemoryRepository(finops),
            exposures=InMemoryRepository(_SEEDED_EXPOSURES),
            dimension_scores=InMemoryRepository(_SEEDED_DIMENSION_SCORES),
            quarantine=InMemoryRepository(_SEEDED_QUARANTINE),
            allocation=allocation,
            site_rotations=InMemoryRepository(rotations),
            site_rotation_compliance=InMemoryRepository(seed_rotation_compliance(now)),
        )

    async def finops_allocation(self, fiscal_period: str) -> List[Dict[str, Any]]:
        """Allocated and unallocated actual cost per currency, summed over every
        record of ``fiscal_period`` (every period when it is empty)."""
        if self.allocation_reader is not None:
            return await self.allocation_reader(fiscal_period)
        rows = await in_warehouse_thread(self.allocation, fiscal_period)
        return [
            {
                "allocated": str(row[0]).lower() not in ("true", "1"),
                "currency_code": row[1],
                "actual_cost": row[2],
                "cost_records": int(row[3]),
            }
            for row in rows
        ]


def active() -> Filter:
    """Entities that stand for themselves now: not merged into another, not retired."""
    return Filter("record_status", Op.EQ, ACTIVE)


# What ServiceNow Hardware Asset Management and Vulnerability Response say of the
# seeded API's server (ADR 0032).
_SEEDED_ASSET_AND_EXPOSURE: Mapping[str, Any] = {
    "serial_number": "vmw-42-1a2b",
    ASSET_LIFECYCLE_STATE: "IN_USE",
    VR_REMEDIATION_STATUS: "PAST_DUE_TTR",
    "vr_open_vit_count": 3,
    "vr_critical_vit_count": 1,
    "vr_overdue_sla_count": 1,
    "vr_max_risk_score": 87,
}


def _seeded_entities() -> List[Dict[str, Any]]:
    shared: Dict[str, Any] = {
        "record_status": ACTIVE,
        "region": "eu-west-1",
        "data_sensitivity": "CONFIDENTIAL",
        "pattern_id": None,
        "pattern_role": None,
        "pattern_conformance": None,
        "csdm_lifecycle_stage": "Operational",
        "csdm_lifecycle_status": "In Use",
        "tbm_cost_pool": "Internal Labor",
        "tbm_sub_tower": None,
        "cost_center": "CC-1001",
        **dict.fromkeys(AI_ATTRIBUTES),
        **dict.fromkeys(EXPOSURE_AND_ASSET_ATTRIBUTES),
        **dict.fromkeys(ROTATION_ATTRIBUTES),
    }
    return [
        {
            **shared,
            "id": "ENT-customer-platform",
            "surviving_enterprise_id": "ENT-customer-platform",
            "canonical_name": "Customer Platform",
            "entity_type": "BusinessApplication",
            "c4_level": "Context",
            "owner_email": "platform@example.com",
            "application_criticality": "HIGH",
            "exploitation_state": None,
            "dog_tag_apm": "APM00042",
            "dog_tag_trmp": None,
            "csdm_class": "Business Application",
            "csdm_domain": "Design and Planning",
            "tbm_tower": "Application",
            "inherent_risk_score": 50,
            LICENSE_COMPLIANCE_STATUS: "NON_COMPLIANT",
            "contributing_sources": ["ServiceNow", "ArchitectureAsCode"],
            "attr_provenance": {
                "canonical_name": "ServiceNow",
                "entity_type": "ServiceNow",
                "c4_level": "ArchitectureAsCode",
                "region": "ServiceNow",
                "owner_email": "ArchitectureAsCode",
                "application_criticality": "ServiceNow",
                "data_sensitivity": "ServiceNow",
                "inherent_risk_score": DERIVED,
                "pattern_id": NONE,
                "pattern_role": NONE,
                "pattern_conformance": NONE,
                "exploitation_state": NONE,
                "dog_tag_apm": "ServiceNow",
                "dog_tag_trmp": NONE,
                "csdm_class": "ServiceNow",
                "csdm_domain": DERIVED,
                "csdm_lifecycle_stage": "ServiceNow",
                "csdm_lifecycle_status": "ServiceNow",
                "tbm_cost_pool": "ServiceNow",
                "tbm_tower": "ServiceNow",
                "tbm_sub_tower": NONE,
                "cost_center": "ServiceNow",
                **dict.fromkeys(AI_ATTRIBUTES, NONE),
                **dict.fromkeys(EXPOSURE_AND_ASSET_ATTRIBUTES, NONE),
                **dict.fromkeys(ROTATION_ATTRIBUTES, NONE),
                LICENSE_COMPLIANCE_STATUS: "ServiceNow",
            },
        },
        {
            **shared,
            "id": "ENT-customer-api",
            "surviving_enterprise_id": "ENT-customer-api",
            "canonical_name": "Customer API",
            "entity_type": "Container",
            "c4_level": "Container",
            "owner_email": "orders@example.com",
            "application_criticality": "HIGH",
            "exploitation_state": "Wide",
            "dog_tag_apm": "APM00042",
            "dog_tag_trmp": "TRMP00007",
            "csdm_class": "Application Service",
            "csdm_domain": "Service Delivery",
            "tbm_tower": "Compute",
            "inherent_risk_score": 80,
            **_SEEDED_ASSET_AND_EXPOSURE,
            "contributing_sources": ["ArchitectureAsCode", "AWS"],
            "attr_provenance": {
                "canonical_name": "ArchitectureAsCode",
                "entity_type": "ArchitectureAsCode",
                "c4_level": "ArchitectureAsCode",
                "region": "AWS",
                "owner_email": "ArchitectureAsCode",
                "application_criticality": "ArchitectureAsCode",
                "data_sensitivity": "ArchitectureAsCode",
                "inherent_risk_score": DERIVED,
                "pattern_id": NONE,
                "pattern_role": NONE,
                "pattern_conformance": NONE,
                "exploitation_state": "GTI",
                "dog_tag_apm": "ArchitectureAsCode",
                "dog_tag_trmp": "ArchitectureAsCode",
                "csdm_class": "ArchitectureAsCode",
                "csdm_domain": DERIVED,
                "csdm_lifecycle_stage": "ArchitectureAsCode",
                "csdm_lifecycle_status": "ArchitectureAsCode",
                "tbm_cost_pool": "AWS",
                "tbm_tower": "AWS",
                "tbm_sub_tower": NONE,
                "cost_center": "AWS",
                **dict.fromkeys(AI_ATTRIBUTES, NONE),
                **dict.fromkeys(EXPOSURE_AND_ASSET_ATTRIBUTES, NONE),
                **dict.fromkeys(ROTATION_ATTRIBUTES, NONE),
                **dict.fromkeys(_SEEDED_ASSET_AND_EXPOSURE, "ServiceNow"),
            },
        },
        _seeded_ai_entity(shared),
    ]


def _seeded_ai_entity(shared: Mapping[str, Any]) -> Dict[str, Any]:
    """An AI system ServiceNow AI Control Tower governs (ADR 0030)."""
    supplied = {
        "canonical_name",
        "entity_type",
        "region",
        "owner_email",
        "application_criticality",
        "data_sensitivity",
        "dog_tag_apm",
        "dog_tag_trmp",
        "csdm_class",
        "csdm_lifecycle_stage",
        "csdm_lifecycle_status",
        "tbm_cost_pool",
        "tbm_tower",
        "cost_center",
        *AI_ATTRIBUTES,
    }
    return {
        **shared,
        "id": "ENT-claims-assistant",
        "surviving_enterprise_id": "ENT-claims-assistant",
        "canonical_name": "Claims Assistant",
        "entity_type": "cmdb_ci_appl_ai_application",
        "c4_level": None,
        "owner_email": "ai-platform@example.com",
        "application_criticality": "HIGH",
        "exploitation_state": None,
        "dog_tag_apm": "APM00077",
        "dog_tag_trmp": "TRMP00031",
        "csdm_class": "AI Application",
        "csdm_domain": "Service Delivery",
        "tbm_tower": "Application",
        "inherent_risk_score": 50,
        AI_RISK_TIER: "HIGH",
        AI_APPROVAL_STATUS: "APPROVED",
        "ai_model_family": "Aurora",
        "ai_hosting_type": "SELF_HOSTED",
        "contributing_sources": ["ServiceNow"],
        "attr_provenance": {
            **{name: "ServiceNow" if name in supplied else NONE for name in CANONICAL_ATTRIBUTES},
            "inherent_risk_score": DERIVED,
            "csdm_domain": DERIVED,
        },
    }


_SEEDED_RELATIONSHIPS: List[Dict[str, Any]] = [
    {
        "id": "rel-1",
        "relationship_type": "Contains",
        "source_enterprise_entity_id": "ENT-customer-platform",
        "target_enterprise_entity_id": "ENT-customer-api",
        "record_status": ACTIVE,
        "contributing_sources": ["ArchitectureAsCode"],
    }
]
_SEEDED_EXPOSURES: List[Dict[str, Any]] = [
    {
        "id": "exp-1",
        "enterprise_entity_id": "ENT-customer-api",
        "source_system": "AWS",
        "provider": "GTI",
        "intel_key": "vulnerability--cve-2026-0001",
        "intel_kind": "vulnerability",
        "cve_id": "CVE-2026-0001",
        "exploitation_state": "Wide",
        "match_method": "cpe",
        "observed_at": datetime(2026, 12, 1, tzinfo=timezone.utc),
    }
]
_SEEDED_DIMENSION_SCORES: List[Dict[str, Any]] = [
    {
        "id": "AWS",
        "source_system": "AWS",
        "active_entities": 120,
        "missing_owner_entities": 6,
        "unclassified_entities": 2,
        "defaulted_entities": 9,
        "quarantined_records": 3,
        "completeness_pct": "95.00",
        "validity_pct": "97.50",
        "uniqueness_pct": "100.00",
        "consistency_pct": "98.33",
        "accuracy_pct": "92.50",
        "timeliness_pct": "99.17",
        "overall_dq_score": "97.08",
    }
]
_SEEDED_QUARANTINE_RUN = "20261201T000000Z-0123abcd"
_SEEDED_QUARANTINE: List[Dict[str, Any]] = [
    {
        "id": f"{_SEEDED_QUARANTINE_RUN}|AWS|{LAYER_CLEANSE}|{MISSING_IDENTITY}",
        "run_id": _SEEDED_QUARANTINE_RUN,
        "source_id": "AWS",
        "quarantine_layer": LAYER_CLEANSE,
        "failure_reason": MISSING_IDENTITY,
        "quarantined_record_count": 3,
        "latest_quarantined_at": datetime(2026, 12, 1, tzinfo=timezone.utc),
    }
]


def _seeded_finops() -> List[Dict[str, Any]]:
    shared: Dict[str, Any] = {
        "source_system": "ServiceNow",
        "fiscal_period": "2026-11",
        "tbm_cost_pool": "Cloud Service Provider",
        "tbm_tower": "Compute",
        "cost_center": "CC-1001",
        "currency_code": "USD",
        "budget_cost": "1500.00",
    }
    return [
        {
            **shared,
            "id": "fin-1",
            "enterprise_entity_id": "ENT-customer-api",
            "allocation_method": DOG_TAG_APM,
            "is_unallocated": False,
            "actual_cost": "1250.50",
        },
        {
            **shared,
            "id": "fin-2",
            "enterprise_entity_id": None,
            "allocation_method": UNALLOCATED,
            "is_unallocated": True,
            "actual_cost": "310.25",
        },
    ]
