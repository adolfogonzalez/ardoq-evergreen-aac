"""Policy violations and drift findings as records of the canonical model (ADR 0079).

The policy engine's results and the drift comparison's results are written as
signed evidence. This module turns the content of one such envelope into
records of the architecture source's batch, as the comparison of the
architects' designs is a record of its own source's batch (ADR 0065): one
record of the evaluation, which says that the engine ran and how many findings
its evidence holds, and one record for each finding. The records are staged
beside the tree's and are never part of the tree, so nothing of them is pushed
to Ardoq.

A finding names what it is on by identifiers alone: the record ID of the
element or of the risk in the design, and the provider with the ID the provider
knows a resource by. The canonical model ties those to an application; nothing
here reads a name to do so.

A drift comparison is made before the run that stages it, so what it says is
held against the bindings the run itself read: a binding the comparison does not
state as compared is staged as not compared, and a finding on a binding that is
no longer the element's is staged as one of another binding.

Kept in one module so the words the engine stages and the words the Gold views
read are the same words. It imports the utilities alone, so the engine and the
canonical model can both read it.
"""

import hashlib
from dataclasses import dataclass, replace
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.read_surface import DRIFT_CATEGORY, POLICY_CATEGORY
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.resource_ids import arn_tail, gcp_alias_keys
from ardoq_sync.utils.security import redact_sensitive_fields
from ardoq_sync.utils.text import words_within

SOURCE = "ArchitectureAsCode"
POLICY_EVIDENCE_CATEGORY = POLICY_CATEGORY
DRIFT_EVIDENCE_CATEGORY = DRIFT_CATEGORY

# The record of an evaluation and the record of a finding. Neither is an element
# of a design: an element's ID starts with a letter or a digit after the prefix
# of the source's records, so no element can take one of these IDs.
EVALUATION_TYPE = "Architecture Evaluation"
FINDING_TYPE = "Architecture Finding"
RECORD_ID_PREFIX = "architecture-as-code-"
EVALUATION_ID_PREFIX = f"{RECORD_ID_PREFIX}_evaluation-"
FINDING_ID_PREFIX = f"{RECORD_ID_PREFIX}_finding-"
RISK_ID_PREFIX = f"{RECORD_ID_PREFIX}risk-"
_FINDING_ID_HEX = 16

ENGINE_POLICY = "policy"
ENGINE_DRIFT = "drift"
ENGINES: Tuple[str, ...] = (ENGINE_POLICY, ENGINE_DRIFT)

# The kinds of a drift finding, as the read model's view of the evidence names
# them, and the one kind the policy engine's rules do not name themselves.
KIND_PHANTOM = "phantom"
KIND_SHADOW = "shadow"
KIND_CONFIGURATION = "configuration"
KIND_RESILIENCY = "resiliency"
KIND_NOT_OBSERVABLE = "not_observable"
KIND_NOT_COMPARED = "not_compared"
DRIFT_KINDS: Tuple[str, ...] = (
    KIND_PHANTOM,
    KIND_SHADOW,
    KIND_CONFIGURATION,
    KIND_RESILIENCY,
    KIND_NOT_OBSERVABLE,
    KIND_NOT_COMPARED,
)
KIND_RISK_MITIGATION = "risk-mitigation"

OPEN = "Open"
WAIVED = "Waived"
NOT_OBSERVABLE = "Not observable"
NOT_COMPARED = "Not compared"
FINDING_STATUSES: Tuple[str, ...] = (OPEN, WAIVED, NOT_OBSERVABLE, NOT_COMPARED)

# How a finding is known: from what a design declares alone, from what was seen
# to run alone, or from the two compared.
BASIS_DECLARED = "declared"
BASIS_OBSERVED = "observed"
BASIS_COMPARED = "derived"
BASES: Tuple[str, ...] = (BASIS_DECLARED, BASIS_OBSERVED, BASIS_COMPARED)

EVALUATED = "Evaluated"
NOT_EVALUATED = "Not evaluated"
EVALUATION_STATUSES: Tuple[str, ...] = (EVALUATED, NOT_EVALUATED)
# Why an engine's results are not in a batch. Each is a sentence a reader is shown.
REASON_NO_POLICY_REPORT = "The run evaluated no policy: the policies or the patterns were not read"
REASON_NOT_SIGNED = "The evidence of the evaluation could not be written"
REASON_NOT_VERIFIED = "The evidence of the evaluation could not be read back and verified"
REASON_NO_DRIFT = "No evidence of a drift comparison has been written"
REASON_OLD_DRIFT = "The newest drift comparison was made more than seven days before the run"
REASON_FUTURE_DRIFT = "The newest drift comparison is dated in the future"
REASON_NO_BINDINGS = (
    "The newest drift comparison does not state which bindings it compared: make it again"
)
REASON_FAILED = "The results of the engine could not be staged: the log of the run says why"
# Why a binding of today's design is staged as not compared, where the
# comparison itself does not say.
NOT_COMPARED_PROVIDER = "The comparison was given no {provider} inventory"
NOT_COMPARED_BINDING = (
    "The comparison did not look at this binding: the design states it since, or stated another"
)
# A drift comparison is made by a command of its own, before the run that
# stages it. One older than this many days before the run is not staged: it
# compared a design and an inventory that are no longer today's.
DRIFT_EVIDENCE_DAYS = 7
# How far ahead of the run's clock the clock of the machine that made a
# comparison may be; a comparison dated later than that is of no time at all.
DRIFT_CLOCK_MINUTES = 5

# The most findings of one kind a batch holds; the record of the evaluation
# counts them all.
MAX_FINDINGS_OF_A_KIND = 500
# A name and a sentence are cut between two words: masking replaces an address
# or an identifier only whole (ADR 0061).
MAX_NAME = 250
MAX_DETAIL = 500
MAX_VALUE = 120
# The greatest number a detail shows: a hundred years in days. An account of a
# cloud can be a number, and is a longer one.
MAX_SHOWN_NUMBER = 36_500

# --- The fields of a staged record --------------------------------------------------
ENGINE_FIELD = "finding_engine"
KIND_FIELD = "finding_kind"
SEVERITY_FIELD = "finding_severity"
STATUS_FIELD = "finding_status"
BASIS_FIELD = "finding_basis"
SUBJECT_RECORD_FIELD = "finding_subject_record_id"
ELEMENT_FIELD = "finding_element_id"
RISK_FIELD = "finding_risk_id"
PROVIDER_FIELD = "finding_provider"
RESOURCE_FIELD = "finding_resource_id"
RESOURCE_NAME_FIELD = "finding_resource_name"
RESOURCE_TYPE_FIELD = "finding_resource_type"
DETAIL_FIELD = "finding_detail"
DECLARED_FIELD = "finding_declared_value"
OBSERVED_FIELD = "finding_observed_value"
# Stated of a finding whose binding is not the one the run read of the design.
OTHER_BINDING_FIELD = "finding_of_another_binding"
WAIVED_UNTIL_FIELD = "finding_waived_until"
EVALUATED_AT_FIELD = "evaluated_at"
EVIDENCE_ID_FIELD = "evidence_id"
EVIDENCE_DIGEST_FIELD = "evidence_sha256"
EVIDENCE_SIGNED_FIELD = "evidence_signed"
EVALUATION_ENGINE_FIELD = "evaluation_engine"
EVALUATION_STATUS_FIELD = "evaluation_status"
EVALUATION_REASON_FIELD = "evaluation_reason"
EVALUATION_SCOPE_FIELD = "evaluation_scope"
EVALUATION_FOUND_FIELD = "evaluation_findings"
EVALUATION_LISTED_FIELD = "evaluation_findings_listed"
EVALUATION_RULES_FIELD = "evaluation_rules_applied"

YES, NO = "Yes", "No"

# Where a drift report states the bindings it compared.
BINDINGS_COMPARED_KEY = "bindingsCompared"
_NOT_EVALUATED_KEY = "notEvaluated"

# The bindings the run read of the design: the record ID of each bound element
# with the provider and the ID of the resource it is bound to.
Bindings = Mapping[str, Tuple[str, str]]
# One binding as two of them are compared: the record ID of the element, the
# provider and the ID, the last two lower-cased as the drift comparison does.
_BindingKey = Tuple[str, str, str]


@dataclass(frozen=True)
class SignedEvidence:
    """One envelope of evidence as it was read back and verified: its ID, the
    digest it is known by, whether a key signed it, when it was written and
    what it holds."""

    evidence_id: str
    sha256: str
    signed: bool
    created_at: str
    content: Mapping[str, Any]


@dataclass(frozen=True)
class _Subject:
    """What a finding is on, by identifiers alone."""

    record_id: Optional[str] = None
    element_id: Optional[str] = None
    risk_id: Optional[str] = None
    provider: Optional[str] = None
    resource_id: Optional[str] = None
    resource_name: Optional[str] = None
    resource_type: Optional[str] = None

    def named(self) -> str:
        """What the name of a finding says it is on; never a resource's ID or
        name, which a name would show unmasked."""
        return self.element_id or self.risk_id or ""


def _text(value: object) -> Optional[str]:
    """``value`` as text, or None for nothing and for what is no plain value."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _items(content: Mapping[str, Any], key: str) -> List[Mapping[str, Any]]:
    found: object = content.get(key)
    if not is_json_array(found):
        return []
    return [item for item in found if is_json_object(item)]


def _entries(content: Mapping[str, Any], key: str) -> int:
    """How many entries the evidence holds under ``key``, readable or not."""
    found: object = content.get(key)
    return len(found) if is_json_array(found) else 0


def _shown(path: object, value: object) -> str:
    """``value`` as a sentence shows it: redacted where the property at
    ``path`` has a credential's name, and cut between two words."""
    name = str(path).rsplit(".", 1)[-1]
    held: object = redact_sensitive_fields({name: value})[name]
    text = _text(held)
    if text is None:
        return "nothing" if held is None else "a value that is no text"
    return words_within(text, MAX_VALUE) or "a value too long to show"


def _element_record(element_id: Optional[str]) -> Optional[str]:
    return f"{RECORD_ID_PREFIX}{element_id}" if element_id else None


def _on_element(entry: Mapping[str, Any]) -> _Subject:
    element_id = _text(entry.get("elementId"))
    return _Subject(
        record_id=_element_record(element_id),
        element_id=element_id,
        provider=_text(entry.get("provider")),
        resource_id=_text(entry.get("resourceId")),
    )


def _name(engine: str, kind: str, subject: _Subject) -> str:
    """The name of a finding's record. It holds no part of the finding's ID,
    which is a digest over the ID of a resource and is masked as an ID is."""
    plain = f"{engine} {kind}"
    on = subject.named()
    return (words_within(f"{plain} on {on}", MAX_NAME) if on else None) or plain


@dataclass(frozen=True)
class _Found:
    """One finding of an engine, before it is a record."""

    kind: str
    subject: _Subject
    detail: str
    status: str
    basis: str
    severity: Optional[str] = None
    waived_until: Optional[str] = None
    # What the design states and what was seen, where the finding is of a
    # value: shown to the readers of the running resources alone.
    declared: Optional[str] = None
    observed: Optional[str] = None
    # Whether the binding it is of is not the one the run read of the design.
    other_binding: bool = False


def _finding_id(engine: str, found: _Found) -> str:
    """The ID of a finding: the same finding of a later run has the same ID,
    and two findings that differ in anything a reader is shown do not. It is a
    digest without a key, so whoever can guess everything it is made of can
    confirm the guess: it is masked as an ID (ADR 0070)."""
    subject = found.subject
    parts = (
        engine,
        found.kind,
        subject.record_id or "",
        subject.provider or "",
        subject.resource_id or "",
        found.detail,
        found.declared or "",
        found.observed or "",
    )
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()
    return f"{FINDING_ID_PREFIX}{digest[:_FINDING_ID_HEX]}"


def _pointer(evidence: SignedEvidence, evaluated_at: str) -> Dict[str, Any]:
    return {
        EVALUATED_AT_FIELD: evaluated_at,
        EVIDENCE_ID_FIELD: evidence.evidence_id,
        EVIDENCE_DIGEST_FIELD: evidence.sha256,
        EVIDENCE_SIGNED_FIELD: YES if evidence.signed else NO,
    }


def _record(record_id: str, name: str, kind: str, fields: Mapping[str, Any]) -> Dict[str, Any]:
    """A record as the architecture source stages its own: a node of no parent,
    no level and no relationship, so nothing of the estate gains a neighbour."""
    return {
        "id": record_id,
        "name": name,
        "depth": 0,
        "source": SOURCE,
        "parent_id": None,
        "resource_type": kind,
        "c4_level": None,
        "extra_fields": {key: value for key, value in fields.items() if value is not None},
    }


def _finding_record(engine: str, found: _Found, pointer: Mapping[str, Any]) -> Dict[str, Any]:
    detail = words_within(found.detail, MAX_DETAIL)
    subject = found.subject
    return _record(
        _finding_id(engine, found),
        _name(engine, found.kind, subject),
        FINDING_TYPE,
        {
            ENGINE_FIELD: engine,
            KIND_FIELD: found.kind,
            SEVERITY_FIELD: found.severity,
            STATUS_FIELD: found.status,
            BASIS_FIELD: found.basis,
            SUBJECT_RECORD_FIELD: subject.record_id,
            ELEMENT_FIELD: subject.element_id,
            RISK_FIELD: subject.risk_id,
            PROVIDER_FIELD: subject.provider,
            RESOURCE_FIELD: subject.resource_id,
            RESOURCE_NAME_FIELD: subject.resource_name,
            RESOURCE_TYPE_FIELD: subject.resource_type,
            DETAIL_FIELD: detail or None,
            DECLARED_FIELD: found.declared,
            OBSERVED_FIELD: found.observed,
            OTHER_BINDING_FIELD: YES if found.other_binding else None,
            WAIVED_UNTIL_FIELD: found.waived_until,
            **pointer,
        },
    )


def evaluation_id(engine: str) -> str:
    return f"{EVALUATION_ID_PREFIX}{engine}"


def _evaluation_record(engine: str, fields: Mapping[str, Any]) -> Dict[str, Any]:
    return _record(
        evaluation_id(engine),
        f"{engine} evaluation",
        EVALUATION_TYPE,
        {EVALUATION_ENGINE_FIELD: engine, **fields},
    )


def unevaluated(engine: str, reason: str) -> Dict[str, Any]:
    """The record of an engine whose results are not in the batch, with why:
    a batch that holds it never reads as one in which nothing was found."""
    return _evaluation_record(
        engine, {EVALUATION_STATUS_FIELD: NOT_EVALUATED, EVALUATION_REASON_FIELD: reason}
    )


def _listed(
    engine: str, found: Iterable[_Found], pointer: Mapping[str, Any]
) -> Tuple[List[Any], int]:
    """The records of ``found``, each finding once and of one kind no more
    than a batch holds, and how many entries say again what another says."""
    records: List[Any] = []
    seen: Set[str] = set()
    of_kind: Dict[str, int] = {}
    repeated = 0
    for finding in found:
        record = _finding_record(engine, finding, pointer)
        if record["id"] in seen:
            repeated += 1
            continue
        seen.add(record["id"])
        if of_kind.get(finding.kind, 0) >= MAX_FINDINGS_OF_A_KIND:
            continue
        records.append(record)
        of_kind[finding.kind] = of_kind.get(finding.kind, 0) + 1
    return records, repeated


def _evaluated(
    engine: str,
    evidence: SignedEvidence,
    evaluated_at: str,
    scope: str,
    in_evidence: int,
    found: Iterable[_Found],
    rules_applied: Optional[int] = None,
) -> List[Any]:
    pointer = _pointer(evidence, evaluated_at)
    findings, repeated = _listed(engine, found, pointer)
    evaluation = _evaluation_record(
        engine,
        {
            EVALUATION_STATUS_FIELD: EVALUATED,
            EVALUATION_SCOPE_FIELD: scope,
            EVALUATION_RULES_FIELD: rules_applied,
            # Two entries that say the same of the same thing are one finding.
            EVALUATION_FOUND_FIELD: in_evidence - repeated,
            EVALUATION_LISTED_FIELD: len(findings),
            **pointer,
        },
    )
    return [evaluation, *findings]


# --- The policy engine ---------------------------------------------------------------


def _violation(entry: Mapping[str, Any], waived: bool) -> Optional[_Found]:
    rule, message = _text(entry.get("rule")), _text(entry.get("message"))
    if rule is None or message is None:
        return None
    element_id = _text(entry.get("elementId"))
    exception: object = entry.get("exception")
    until = _text(exception.get("expires")) if is_json_object(exception) else None
    return _Found(
        kind=rule,
        subject=_Subject(record_id=_element_record(element_id), element_id=element_id),
        detail=message,
        status=WAIVED if waived else OPEN,
        basis=BASIS_DECLARED,
        severity=_text(entry.get("severity")),
        waived_until=until if waived else None,
    )


def _risk_breach(entry: Mapping[str, Any]) -> Optional[_Found]:
    risk_id, message = _text(entry.get("riskId")), _text(entry.get("message"))
    if risk_id is None or message is None:
        return None
    return _Found(
        kind=KIND_RISK_MITIGATION,
        subject=_Subject(record_id=f"{RISK_ID_PREFIX}{risk_id}", risk_id=risk_id),
        detail=message,
        status=OPEN,
        basis=BASIS_DECLARED,
    )


def _applied(rule: Mapping[str, Any]) -> bool:
    """Whether a rule judged the design: the engine notes of one that is
    switched off, and of one that found nothing it applies to, why it did not."""
    return rule.get("evaluated") is True and _text(rule.get("note")) is None


def _rules_scope(content: Mapping[str, Any]) -> Tuple[int, str]:
    """How many rules judged the design, and the sentence that says so and
    names those that did not."""
    rules = _items(content, "rules")
    skipped = [
        _text(rule.get("rule")) or "a rule of no name" for rule in rules if not _applied(rule)
    ]
    applied = len(rules) - len(skipped)
    scope = f"{applied} of {len(rules)} rules applied"
    if skipped:
        named = words_within(f"{scope}; not applied: {', '.join(skipped)}", MAX_DETAIL)
        scope = named or scope
    return applied, scope


_POLICY_LISTS: Tuple[str, ...] = ("violations", "waived", "riskPolicyViolations")


def policy_records(evidence: SignedEvidence) -> List[Any]:
    """The records of one envelope of the policy engine's evidence: the
    evaluation, each violation, each violation an exception waives and each
    breach of the risk policy."""
    content = evidence.content
    applied, scope = _rules_scope(content)
    found: List[Optional[_Found]] = [
        *(_violation(entry, False) for entry in _items(content, "violations")),
        *(_violation(entry, True) for entry in _items(content, "waived")),
        *(_risk_breach(entry) for entry in _items(content, "riskPolicyViolations")),
    ]
    return _evaluated(
        ENGINE_POLICY,
        evidence,
        evidence.created_at,
        scope,
        sum(_entries(content, key) for key in _POLICY_LISTS),
        (finding for finding in found if finding is not None),
        rules_applied=applied,
    )


# --- The drift comparison ------------------------------------------------------------


def _in_detail(value: object) -> Optional[str]:
    """``value`` where a detail may show it: a truth value or a small number.
    A detail is read by every consumer, and a text can hold the ID of an
    account in a form nothing here knows, so no text is shown in one."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)) and abs(value) <= MAX_SHOWN_NUMBER:
        return str(value)
    return None


def _phantom(entry: Mapping[str, Any]) -> Optional[_Found]:
    subject = _on_element(entry)
    if subject.element_id is None:
        return None
    return _Found(
        KIND_PHANTOM,
        subject,
        "No resource of the provider's inventory has the ID the element is bound to.",
        OPEN,
        BASIS_COMPARED,
    )


def _shadow(entry: Mapping[str, Any]) -> Optional[_Found]:
    provider, resource_id = _text(entry.get("provider")), _text(entry.get("resourceId"))
    if provider is None or resource_id is None:
        return None
    subject = _Subject(
        provider=provider,
        resource_id=resource_id,
        resource_name=_text(entry.get("name")),
        resource_type=_text(entry.get("resourceType")),
    )
    return _Found(
        KIND_SHADOW,
        subject,
        "A running resource that no element of the design is bound to.",
        OPEN,
        BASIS_OBSERVED,
    )


def _configuration(entry: Mapping[str, Any]) -> Optional[_Found]:
    subject, attribute = _on_element(entry), _text(entry.get("attribute"))
    if subject.element_id is None or attribute is None:
        return None
    detail = f"{attribute}: the declared value and the actual value differ"
    note = _text(entry.get("note"))
    return _Found(
        KIND_CONFIGURATION,
        subject,
        f"{detail}; {note}" if note else detail,
        OPEN,
        BASIS_COMPARED,
        declared=_shown(attribute, entry.get("declared")),
        observed=_shown(attribute, entry.get("actual")),
    )


def _resiliency(entry: Mapping[str, Any]) -> Optional[_Found]:
    subject, capability = _on_element(entry), _text(entry.get("property"))
    if subject.element_id is None or capability is None:
        return None
    expected, actual = _in_detail(entry.get("expected")), _in_detail(entry.get("actual"))
    shown = expected is not None and actual is not None
    return _Found(
        KIND_RESILIENCY,
        subject,
        f"{capability}: expected {expected}, actual {actual}"
        if shown
        else f"{capability}: what is expected and what was seen differ",
        OPEN,
        BASIS_COMPARED,
        severity=_text(entry.get("severity")),
        declared=_shown(capability, entry.get("expected")),
        observed=_shown(capability, entry.get("actual")),
    )


def _not_observable(entry: Mapping[str, Any]) -> Optional[_Found]:
    subject, capability = _on_element(entry), _text(entry.get("property"))
    if subject.element_id is None or capability is None:
        return None
    reason = _text(entry.get("reason")) or "the inventory does not show it"
    expected = _in_detail(entry.get("expected"))
    asked = capability if expected is None else f"{capability}: expected {expected}"
    return _Found(
        KIND_NOT_OBSERVABLE,
        subject,
        f"{asked}; {reason}",
        NOT_OBSERVABLE,
        BASIS_COMPARED,
        declared=_shown(capability, entry.get("expected")),
    )


def _not_compared(entry: Mapping[str, Any]) -> Optional[_Found]:
    subject = _on_element(entry)
    if subject.element_id is None:
        return None
    reason = _text(entry.get("reason")) or "its provider's inventory was not compared"
    return _Found(KIND_NOT_COMPARED, subject, reason, NOT_COMPARED, BASIS_COMPARED)


# Where the evidence keeps each kind, with how an entry of it is read.
_DRIFT_LISTS: Sequence[Tuple[str, Callable[[Mapping[str, Any]], Optional[_Found]]]] = (
    ("phantom", _phantom),
    ("shadow", _shadow),
    ("configuration", _configuration),
    ("resiliencyDrift", _resiliency),
    ("resiliencyNotObservable", _not_observable),
    (_NOT_EVALUATED_KEY, _not_compared),
)


def _drift_total(content: Mapping[str, Any]) -> int:
    """Every finding the comparison made: the evidence lists a bounded sample
    of the resources no design claims and counts them all in its summary."""
    total = sum(_entries(content, key) for key, _ in _DRIFT_LISTS if key != "shadow")
    summary: object = content.get("summary")
    counted: object = summary.get("shadow") if is_json_object(summary) else None
    shadow = counted if type(counted) is int else 0
    return total + max(shadow, _entries(content, "shadow"))


def _providers(content: Mapping[str, Any]) -> List[str]:
    found: object = content.get("providersEvaluated")
    named = found if is_json_array(found) else []
    return sorted({text for item in named if (text := _text(item)) is not None})


def _comparison_scope(providers: Sequence[str], compared: int, bound: int) -> str:
    given = (
        f"Providers compared: {', '.join(providers)}"
        if providers
        else "No provider's inventory was compared"
    )
    return f"{given}; {compared} of {bound} bindings of the design compared"


def states_bindings(evidence: SignedEvidence) -> bool:
    """Whether the comparison states which bindings it compared. Of one that
    does not, nothing tells a binding that agrees from one it never saw."""
    return is_json_array(evidence.content.get(BINDINGS_COMPARED_KEY))


def _key(record_id: str, provider: str, resource_id: str) -> _BindingKey:
    return record_id, provider.lower(), resource_id.lower()


def _stated(content: Mapping[str, Any], key: str) -> Dict[_BindingKey, _Subject]:
    """The bindings the comparison states under ``key``, each with what it is
    on; an entry that does not name an element, a provider and an ID is none."""
    stated: Dict[_BindingKey, _Subject] = {}
    for entry in _items(content, key):
        on = _on_element(entry)
        if on.record_id is not None and on.provider is not None and on.resource_id is not None:
            stated[_key(on.record_id, on.provider, on.resource_id)] = on
    return stated


def _ids(resource_id: str) -> Tuple[str, ...]:
    """``resource_id`` lower-cased, and of an ARN its resource part too."""
    held = resource_id.lower()
    return (held, arn_tail(held)) if held.startswith("arn:") else (held,)


def _claimed(bound: Bindings) -> FrozenSet[Tuple[str, str]]:
    """Each resource the design binds an element to, by the provider and every
    ID the binding alone gives it."""
    return frozenset(
        (provider.lower(), held)
        for provider, resource_id in bound.values()
        for held in _ids(resource_id)
    )


class _Today:
    """What a comparison states, held against the bindings the run read."""

    def __init__(self, content: Mapping[str, Any], bound: Bindings) -> None:
        self._bound = bound
        self._now = frozenset(_key(record, *binding) for record, binding in bound.items())
        self._claimed = _claimed(bound)
        self._compared = _stated(content, BINDINGS_COMPARED_KEY)
        self._left_out = _stated(content, _NOT_EVALUATED_KEY)
        self._providers = frozenset(name.lower() for name in _providers(content))
        # What each element was bound to, by whether it was compared.
        self._of_element: Dict[Tuple[bool, str], _BindingKey] = {
            (compared, key[0]): key
            for compared, stated in ((True, self._compared), (False, self._left_out))
            for key in stated
        }

    def compared(self) -> int:
        """How many of the design's bindings the comparison looked at."""
        return len(self._now & self._compared.keys())

    def placed(self, found: _Found) -> _Found:
        """``found`` with the resource its element was bound to, where the
        comparison names it beside the finding alone, and whether that binding
        is no longer the design's."""
        subject = found.subject
        if subject.record_id is None:
            return replace(found, other_binding=self._is_claimed(subject))
        compared = found.kind != KIND_NOT_COMPARED
        key = self._of_element.get((compared, subject.record_id))
        if key is None:
            return replace(found, other_binding=True)
        if subject.resource_id is None:
            on = (self._compared if compared else self._left_out)[key]
            subject = replace(subject, provider=on.provider, resource_id=on.resource_id)
        return replace(found, subject=subject, other_binding=key not in self._now)

    def _is_claimed(self, subject: _Subject) -> bool:
        """Whether the design now binds an element to a resource the comparison
        says no element is bound to: by the ID the comparison lists, by an ARN
        that ends in it or by a Google Cloud name without its service. An ID
        the comparison knows and does not list, a VMware instance UUID or the
        ARN of a queue known by its URL, is not recognised, and the resource
        stays an open finding until the next comparison."""
        provider = (subject.provider or "").lower()
        ids = [*_ids(subject.resource_id or ""), *gcp_alias_keys(subject.resource_id)]
        return any((provider, held) in self._claimed for held in ids)

    def never_compared(self, listed: Iterable[str]) -> List[_Found]:
        """A finding for each binding of the design the comparison did not look
        at, but those of the records ``listed``, which say so already."""
        said = frozenset(listed)
        found: List[_Found] = []
        for record_id, (provider, resource_id) in sorted(self._bound.items()):
            if _key(record_id, provider, resource_id) in self._compared or record_id in said:
                continue
            reason = (
                NOT_COMPARED_BINDING
                if provider.lower() in self._providers
                else NOT_COMPARED_PROVIDER.format(provider=provider)
            )
            subject = _Subject(
                record_id=record_id,
                element_id=record_id.removeprefix(RECORD_ID_PREFIX),
                provider=provider,
                resource_id=resource_id,
            )
            found.append(_Found(KIND_NOT_COMPARED, subject, reason, NOT_COMPARED, BASIS_COMPARED))
        return found


def _said_not_compared(records: Iterable[Mapping[str, Any]]) -> List[str]:
    """The elements whose binding of today a listed record says was not compared."""
    said: List[str] = []
    for record in records:
        fields = record["extra_fields"]
        if fields.get(KIND_FIELD) == KIND_NOT_COMPARED and OTHER_BINDING_FIELD not in fields:
            said.append(str(fields[SUBJECT_RECORD_FIELD]))
    return said


def drift_generated_at(evidence: SignedEvidence) -> str:
    """When the comparison was made: the time its report states, or the time
    its evidence was written."""
    return _text(evidence.content.get("generatedAt")) or evidence.created_at


def drift_records(evidence: SignedEvidence, bound: Bindings) -> List[Any]:
    """The records of one envelope of the drift comparison's evidence: the
    evaluation and each finding, with what was not observable and what was
    not compared among them, since neither is a finding of none.

    ``bound`` is the bindings the run read of the design. Each one the
    comparison does not state as compared is a finding ``Not compared`` after
    those of the evidence: beside the count of what the evidence holds, and
    past the bound of a kind, because an element left out would read as one
    that agrees with what runs. There are never more than the design binds."""
    content = evidence.content
    today = _Today(content, bound)
    found: List[Optional[_Found]] = [
        read(entry) for key, read in _DRIFT_LISTS for entry in _items(content, key)
    ]
    evaluated_at = drift_generated_at(evidence)
    records = _evaluated(
        ENGINE_DRIFT,
        evidence,
        evaluated_at,
        _comparison_scope(_providers(content), today.compared(), len(bound)),
        _drift_total(content),
        (today.placed(finding) for finding in found if finding is not None),
    )
    pointer = _pointer(evidence, evaluated_at)
    never = today.never_compared(_said_not_compared(records[1:]))
    return [*records, *(_finding_record(ENGINE_DRIFT, finding, pointer) for finding in never)]
