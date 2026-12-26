"""Whether an Ardoq tenant has what the use-case blueprint asks for (ADR 0031).

``judge_workspace`` compares one workspace context with one role's requirement
and ``judge_reports`` a report list with the expected names; each returns one
check per thing looked for. Nothing here makes a request: a caller reads Ardoq
and passes what it read, so the bootstrap audit and the engine's readiness
operation reach the same verdict from the same input.
"""

from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.architecture.ardoq_blueprint import (
    FieldRequirement,
    WorkspaceRequirement,
    name_key,
)
from ardoq_sync.architecture.ardoq_use_cases import (
    SURVEYS,
    expected_report_names,
    use_cases_for,
)
from ardoq_sync.field_model import workspace_fields
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import ascii_int

# Where a readiness result is kept: the evidence category it is signed under, the
# source it is filed as and the typed view that gives one row per check.
EVIDENCE_CATEGORY = "ardoq_readiness"
EVIDENCE_SOURCE = "Ardoq"
READINESS_VIEW = "v_evidence_ardoq_readiness"

MAX_MESSAGE_LENGTH = 300

KIND_WORKSPACE = "workspace"
KIND_COMPONENT_TYPE = "component_type"
KIND_FIELD = "field"
KIND_SURVEY_FIELD = "survey_field"
KIND_REFERENCE_TYPE = "reference_type"
KIND_REPORT = "report"
KINDS: Tuple[str, ...] = (
    KIND_WORKSPACE,
    KIND_COMPONENT_TYPE,
    KIND_FIELD,
    KIND_SURVEY_FIELD,
    KIND_REFERENCE_TYPE,
    KIND_REPORT,
)

STATUS_PRESENT = "present"
STATUS_MISSING = "missing"
STATUS_AMBIGUOUS = "ambiguous"
STATUS_UNREACHABLE = "unreachable"
STATUS_NOT_CONFIGURED = "not_configured"
STATUSES: Tuple[str, ...] = (
    STATUS_PRESENT,
    STATUS_MISSING,
    STATUS_AMBIGUOUS,
    STATUS_UNREACHABLE,
    STATUS_NOT_CONFIGURED,
)
GAP_STATUSES: Tuple[str, ...] = (STATUS_MISSING, STATUS_AMBIGUOUS, STATUS_UNREACHABLE)


# Each helper names only the use cases the ServiceNow products that are on let
# in (ADR 0032): with none on, UC-15 and UC-16 are named by no check.


def _use_cases_of_role(requirement: WorkspaceRequirement) -> Tuple[str, ...]:
    return tuple(
        use_case.id
        for use_case in use_cases_for(requirement.products)
        if requirement.role in use_case.workspaces
    )


def _use_cases_of_field(requirement: WorkspaceRequirement, field: str) -> Tuple[str, ...]:
    return tuple(
        use_case.id
        for use_case in use_cases_for(requirement.products)
        if requirement.role in use_case.workspaces and field in use_case.fields
    )


def _use_cases_of_report(name: str, products: Sequence[str]) -> Tuple[str, ...]:
    """The use cases that name the blueprint report ``name`` is, compared as the
    report list is. A name the operator's list adds, which no use case names, has
    none."""
    wanted = name_key(name)
    return tuple(
        use_case.id
        for use_case in use_cases_for(products)
        if any(name_key(report) == wanted for report in use_case.reports)
    )


@dataclass(frozen=True)
class ReadinessCheck:
    """One thing looked for in one environment, and whether it was found.
    ``required`` is false for a field no use case names: the sync sends it where
    the workspace has it and leaves it out where it has not. Every expected report
    is required, also one the operator's list adds that no use case names."""

    environment: str
    workspace_role: str
    kind: str
    name: str
    status: str
    required: bool
    use_cases: Tuple[str, ...]
    message: str

    def as_dict(self) -> Dict[str, Any]:
        return {
            "environment": self.environment,
            "workspace_role": self.workspace_role,
            "kind": self.kind,
            "name": self.name,
            "status": self.status,
            "required": self.required,
            "use_cases": list(self.use_cases),
            "message": self.message[:MAX_MESSAGE_LENGTH],
        }

    @property
    def is_gap(self) -> bool:
        """Whether an operator has something to fix: a required thing missing, found
        twice or unreadable. What is not configured was not looked for."""
        return self.required and self.status in GAP_STATUSES


def unconfigured_workspace(environment: str, requirement: WorkspaceRequirement) -> ReadinessCheck:
    return ReadinessCheck(
        environment,
        requirement.role,
        KIND_WORKSPACE,
        requirement.expected_name,
        STATUS_NOT_CONFIGURED,
        True,
        _use_cases_of_role(requirement),
        f"No workspace ID is configured in {requirement.setting}.",
    )


def unreachable_workspace(
    environment: str, requirement: WorkspaceRequirement, reason: str
) -> ReadinessCheck:
    """``reason`` is the caller's own words for the failure: never a response body."""
    return ReadinessCheck(
        environment,
        requirement.role,
        KIND_WORKSPACE,
        requirement.expected_name,
        STATUS_UNREACHABLE,
        True,
        _use_cases_of_role(requirement),
        f"The workspace could not be read: {reason}.",
    )


def _objects(value: object) -> List[Dict[str, Any]]:
    """The JSON objects of a JSON array; none for anything else."""
    if not is_json_array(value):
        return []
    return [entry for entry in value if is_json_object(entry)]


def _names(entries: object, key: str) -> Set[str]:
    found: Set[str] = set()
    for entry in _objects(entries):
        value = entry.get(key)
        if isinstance(value, str) and value:
            found.add(value)
    return found


def _reference_type_found(wanted: object, context: Mapping[str, Any]) -> bool:
    ids: Set[int] = set()
    names: Set[str] = set()
    for entry in _objects(context.get("referenceTypes")):
        type_id, name = entry.get("type"), entry.get("name")
        if isinstance(type_id, int) and not isinstance(type_id, bool):
            ids.add(type_id)
        if isinstance(name, str):
            names.add(name)
    if isinstance(wanted, bool):
        return False
    if isinstance(wanted, int):
        return wanted in ids
    # As the engine's parse_reference_type: a string of ASCII digits is a type's ID.
    text = str(wanted).strip()
    number = ascii_int(text)
    return text in names if number is None else number in ids


def _field_check(
    environment: str,
    requirement: WorkspaceRequirement,
    field: FieldRequirement,
    by_type: Mapping[str, FrozenSet[str]],
    all_keys: Set[str],
) -> ReadinessCheck:
    expected = [name for name in field.component_types if name in by_type]
    looked_on = expected or list(by_type)
    present = any(field.name in by_type[name] for name in looked_on)
    role = requirement.role
    use_cases = _use_cases_of_field(requirement, field.name)
    if present:
        status, message = STATUS_PRESENT, "The field is writable on a component type."
    elif field.name in all_keys:
        status = STATUS_MISSING
        message = (
            "The workspace has the field, but it is calculated, read-only or on none of "
            "the component types the sync writes it to."
        )
    else:
        status, message = STATUS_MISSING, "The workspace has no field with this API name."
    return ReadinessCheck(
        environment, role, KIND_FIELD, field.name, status, bool(use_cases), use_cases, message
    )


def judge_workspace(
    environment: str,
    requirement: WorkspaceRequirement,
    context: object,
    reference_types: Mapping[str, object],
) -> List[ReadinessCheck]:
    """One check for the workspace and one for each component type, field, survey
    field and reference type it needs. ``context`` is the workspace context as
    Ardoq returned it; ``reference_types`` gives each configured key's number or
    name, and lacks a key that is not configured."""
    role = requirement.role
    role_use_cases = _use_cases_of_role(requirement)
    # The mapper's own reading of the context (ADR 0024), so the audit calls a
    # field writable exactly where the sync would write it.
    fields = workspace_fields(context)
    if fields is None or not is_json_object(context):
        return [
            unreachable_workspace(
                environment, requirement, "its context lacks the documented lists"
            )
        ]
    checks = [
        ReadinessCheck(
            environment,
            role,
            KIND_WORKSPACE,
            requirement.expected_name,
            STATUS_PRESENT,
            True,
            role_use_cases,
            "The workspace was read.",
        )
    ]
    type_names = _names(context.get("componentTypes"), "name")
    for name in requirement.component_types:
        found = name in type_names
        checks.append(
            ReadinessCheck(
                environment,
                role,
                KIND_COMPONENT_TYPE,
                name,
                STATUS_PRESENT if found else STATUS_MISSING,
                True,
                role_use_cases,
                "The workspace model has the component type."
                if found
                else "The workspace model has no component type of this name; "
                "its nodes take the fallback type.",
            )
        )
    by_type = fields.by_type
    all_keys = _names(context.get("customFields"), "apiKey")
    checks.extend(
        _field_check(environment, requirement, field, by_type, all_keys)
        for field in requirement.fields
    )
    for name in requirement.survey_fields:
        found = name in all_keys
        checks.append(
            ReadinessCheck(
                environment,
                role,
                KIND_SURVEY_FIELD,
                name,
                STATUS_PRESENT if found else STATUS_MISSING,
                True,
                tuple(survey.use_case for survey in SURVEYS if survey.field == name),
                "The workspace has the survey field."
                if found
                else "The workspace has no survey field with this API name.",
            )
        )
    for entry in requirement.reference_types:
        wanted = reference_types.get(entry.key)
        if wanted is None or wanted == "":
            status, message = STATUS_NOT_CONFIGURED, "No reference type is configured for this key."
        elif _reference_type_found(wanted, context):
            status, message = STATUS_PRESENT, "The workspace model has the reference type."
        else:
            status = STATUS_MISSING
            message = (
                "The workspace model has no reference type with the configured number or name."
            )
        checks.append(
            ReadinessCheck(
                environment,
                role,
                KIND_REFERENCE_TYPE,
                entry.key,
                status,
                True,
                role_use_cases,
                message,
            )
        )
    return checks


def judge_reports(
    environment: str,
    report_names: Sequence[str],
    expected: Optional[Sequence[str]] = None,
    products: Sequence[str] = (),
) -> List[ReadinessCheck]:
    """One check per expected report: found once, not at all, or more than once.
    Names are compared without regard to case or surrounding spaces. Without
    ``expected`` the blueprint's reports wanted with ``products`` on are looked
    for."""
    counts: Dict[str, int] = {}
    for name in report_names:
        counts[name_key(name)] = counts.get(name_key(name), 0) + 1
    checks: List[ReadinessCheck] = []
    for name in expected_report_names(products) if expected is None else expected:
        found = counts.get(name_key(name), 0)
        if found == 1:
            status, message = STATUS_PRESENT, "One report has this name."
        elif found == 0:
            status, message = STATUS_MISSING, "No report has this name."
        else:
            status, message = STATUS_AMBIGUOUS, f"{found} reports have this name."
        checks.append(
            ReadinessCheck(
                environment,
                "",
                KIND_REPORT,
                name,
                status,
                True,
                _use_cases_of_report(name, products),
                message,
            )
        )
    return checks


def unreachable_reports(
    environment: str,
    reason: str,
    expected: Optional[Sequence[str]] = None,
    products: Sequence[str] = (),
) -> List[ReadinessCheck]:
    return [
        ReadinessCheck(
            environment,
            "",
            KIND_REPORT,
            name,
            STATUS_UNREACHABLE,
            True,
            _use_cases_of_report(name, products),
            f"The report list could not be read: {reason}.",
        )
        for name in (expected_report_names(products) if expected is None else expected)
    ]


def status_counts(statuses: Iterable[object]) -> Dict[str, int]:
    """How many of ``statuses`` are each status, every status listed and no other."""
    counts = dict.fromkeys(STATUSES, 0)
    for status in statuses:
        if isinstance(status, str) and status in counts:
            counts[status] += 1
    return counts


def summarise(checks: Sequence[ReadinessCheck]) -> Dict[str, int]:
    """How many checks have each status, every status listed."""
    return status_counts(check.status for check in checks)
