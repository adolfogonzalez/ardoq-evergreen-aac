"""Architecture decisions as a ServiceNow instance answers for them (ADR 0084):
artifacts, their versions and what each is related to.

The columns, the choices and the shape of a row are those a developer instance
answered on 2026-12-27. Its three tables were empty, so what the rows say is
made up; sample rows made there on 2026-12-28 had the same shape. A column the
table does not have is left out of every row, as the instance leaves it out, and
is no error."""

from typing import Any, Dict, List, Mapping, Optional

from test_connector_servicenow import field, row, table_rows

ARTIFACT = "sn_apm_architectural_artifact"
VERSION = "sn_apm_architectural_version"
RELATED = "sn_apm_related_entities"
CATEGORY = field("cat1", "Architecture Decision")
STATES: Mapping[str, str] = {
    "draft": "Draft",
    "submitted": "Submitted",
    "in_process": "In Process",
    "approved": "Approved",
    "approved_not_current": "Approved - Not Current",
    "rejected": "Rejected",
}

Rows = Dict[str, List[Dict[str, Any]]]


def artifact(sys_id: str, name: str, approved: Optional[str] = None, **fields: Any) -> Any:
    values: Dict[str, Any] = {
        "sys_class_name": field(ARTIFACT, "Architectural Artifact"),
        "name": name,
        "owner.email": "Pat.Doe@Example.com",
        "state": field("active", "Active"),
        "architectural_category": CATEGORY,
        "architectural_category.name": "Architecture Decision",
        "approved_version": field(approved, "shown") if approved else field(""),
        "sys_updated_on": "2026-11-20 09:30:00",
        # What the reader never asks for.
        "description": "The words of the decision",
        "comments": "A comment",
        "url": "https://files.example.com/decision",
        "work_notes": "A note",
    }
    values.update(fields)
    return row(sys_id=sys_id, **values)


def version(sys_id: str, of: str, number: str, state: str, **fields: Any) -> Dict[str, Any]:
    values: Dict[str, Any] = {
        "document": field(of, "The decision"),
        "version": f"{number}.0",
        "version_number": number,
        "state": field(state, STATES.get(state, state.title())),
        "sys_created_on": f"2026-11-{int(number):02d} 08:00:00",
        "body": "The text of this version",
    }
    values.update(fields)
    return row(sys_id=sys_id, **values)


def related(sys_id: str, of: str, target: str, table: str = "cmdb_ci_business_app") -> Any:
    return row(
        sys_id=sys_id,
        document=field(of, "The decision"),
        target_record=field(target, "what it is called"),
        table_name=field(table, "Its table"),
    )


def decision_rows() -> Rows:
    """The rows of the connector's own tests with three decisions, a diagram and
    a standard: one approved, one approved with a later draft, one never
    approved. ``a1`` is an application, ``p1`` a technology product and ``c1`` a
    server."""
    return {
        **table_rows(),
        ARTIFACT: [
            artifact("d1", "Use one event bus", "v1"),
            artifact("d2", "Keep orders in PostgreSQL", "v2"),
            artifact("d3", "Move the web tier"),
            artifact(
                "x1",
                "Landscape",
                "v9",
                architectural_category=field("cat2", "Diagram"),
                **{"architectural_category.name": "Diagram"},
            ),
            artifact(
                "x2",
                "Naming standard",
                architectural_category=field(""),
                **{"architectural_category.name": ""},
            ),
        ],
        VERSION: [
            version("v1", "d1", "1", "approved"),
            version("v2", "d2", "1", "approved"),
            version("v3", "d2", "2", "draft"),
            version("v4", "d3", "1", "submitted"),
            version("v9", "x1", "1", "approved"),
        ],
        RELATED: [
            related("e1", "d1", "a1"),
            # Twice: one relationship.
            related("e2", "d1", "a1"),
            related("e3", "d2", "p1", "sn_tech_product"),
            related("e4", "d2", "a1"),
            related("e5", "d3", "c1", "cmdb_ci_linux_server"),
            related("e6", "d3", "gone1", "cmdb_ci_server"),
            related("e7", "x1", "a1"),
        ],
    }
