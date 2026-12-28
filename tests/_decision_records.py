"""Architecture decisions as the two sources stage them (ADR 0084): those of
ServiceNow as its connector keeps them, and the decision files of a design,
which the run's own code turns into records.

``published`` and ``designed`` are what the estate of the tests on both back
ends is given."""

import dataclasses
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from _findings_records import PUBLISHED_ELEMENT
from _flow_records import application, snow

from ardoq_sync import architecture_decisions as words
from ardoq_sync.architecture.design_decisions import design_records
from ardoq_sync.csdm import ARCHITECTURE_DECISION_TYPE, TECHNOLOGY_PRODUCT_TYPE
from ardoq_sync.models import ResourceNode

ASKED = {words.READ_FIELD: words.READ}
REFUSED = {words.READ_FIELD: words.NOT_READ, words.READ_REASON_FIELD: "No marker is set"}
SETTLEMENTS = "APM00899"
DECISION_OWNER = "pat.doe@corp.example"


@dataclass(frozen=True)
class File:
    """A decision file as the repository loader gives it."""

    doc_id: Optional[str]
    title: Optional[str]
    element_ids: Tuple[str, ...] = ()
    status: Optional[str] = "accepted"
    path: str = "09-decisions/0001-a.md"


def decision(sys_id: str, title: str, *governs: str, **fields: Any) -> ResourceNode:
    """A decision as the ServiceNow connector keeps it."""
    held: Dict[str, Any] = {words.STATE_FIELD: words.APPROVED, words.VERSION_FIELD: "3.0"}
    held.update(fields)
    if governs:
        held["cmdb_relationships"] = [[f"servicenow-{of}", words.GOVERNS] for of in governs]
    return snow(sys_id, ARCHITECTURE_DECISION_TYPE, title, **held)


def told(records: Sequence[object]) -> List[object]:
    """``records``, each application saying that the decisions were read, as
    every one does of a run that read them."""
    return [
        dataclasses.replace(record, extra_fields={**record.extra_fields, **ASKED})
        if isinstance(record, ResourceNode) and record.resource_type == "BusinessApplication"
        else record
        for record in records
    ]


def published() -> List[ResourceNode]:
    """An application that uses a product, and a decision of each tie: of
    Payments, with a later draft; of the server two applications run on; of
    the product; and one whose every relation was not read."""
    return [
        application(
            "settle", SETTLEMENTS, "Settlements", cmdb_relationships=[["servicenow-bus", "USES"]]
        ),
        snow("bus", TECHNOLOGY_PRODUCT_TYPE, "Event Bus"),
        decision(
            "d-ledger",
            "Keep one ledger of payments",
            "pay",
            **{
                words.NEWER_VERSION_FIELD: "4.0",
                words.NEWER_STATE_FIELD: "Draft",
                words.DOCUMENT_STATE_FIELD: "Active",
                words.CATEGORY_FIELD: "Architecture Decision",
                words.ADDRESS_FIELD: "https://cmdb.example.com/decision?id=d-ledger",
                words.CHANGED_AT_FIELD: "2026-11-20 09:30:00",
                "owner_email": DECISION_OWNER,
            },
        ),
        decision("d-host", "Patch the shared host monthly", "shared"),
        decision("d-bus", "Use one event bus", "bus"),
        decision(
            "d-gone",
            "Retire the old database",
            **{
                words.STATE_FIELD: "Rejected",
                words.TARGETS_NOT_FOUND_FIELD: 1,
                words.TARGETS_NOT_FOUND_LIST_FIELD: ["cmdb_ci_db_instance gone1"],
            },
        ),
    ]


def designed() -> List[Any]:
    """The decision files of that estate's design: one names a part of
    Payments, and one names nothing."""
    return design_records(
        [
            File("0007", "Put a gate before payments", (PUBLISHED_ELEMENT,)),
            File("0008", "Write short documents", path="09-decisions/0008-b.md"),
        ]
    )
