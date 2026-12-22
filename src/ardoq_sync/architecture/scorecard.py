"""Scores an application against the Azure Well-Architected Framework and NIST
SP 800-160 Vol. 2 Rev. 1, from the fields its resources already carry (ADR 0050).

The rules are data: ``scorecard_rules.json`` beside this module. Each rule reads
one field of a resource and says which Well-Architected pillar, and which cyber
resiliency technique and objectives, it is evidence for. To add a rule, add an
entry to that file; nothing here changes.

A rule is judged on every resource of the application that it applies to and
that carries its field. An application with no such resource is not assessed by
the rule, which then counts for nothing: a score is the share of what could be
judged, never a zero for what could not, and never a pass for what was not
read. A field a resource does not carry, an amount that is not a number and a
capability the product reference library does not describe are each not
assessed. A score is evidence read from configuration. It is not a certificate
of compliance with either framework.
"""

import json
from dataclasses import dataclass
from importlib import resources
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
    Tuple,
    cast,
)

from ardoq_sync.architecture.product_capabilities import CAPABILITIES_FIELD
from ardoq_sync.architecture.scorecard_fields import (
    NIST_OBJECTIVES,
    NIST_TECHNIQUES,
    TECHNIQUE_OBJECTIVES,
    WAF_PILLARS,
)
from ardoq_sync.architecture.technology_products import NAMED_PRODUCTS
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY, DEFAULT_TYPE_REGISTRY
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.numbers import ascii_number, finite_float, is_ascii_digits

SCHEMA_VERSION = 1
RULES_FILE = "scorecard_rules.json"

EQUALS, NOT_EQUALS, IN, NOT_IN = "equals", "notEquals", "in", "notIn"
CONTAINS, CAPABILITY, DISTINCT_AT_LEAST = "contains", "capability", "distinctAtLeast"
AT_LEAST, AT_MOST, AT_MOST_FIELD = "atLeast", "atMost", "atMostField"
# The one grouping a rule that counts over resources may name.
WITHIN_RESOURCE_TYPE = "resourceType"
CONDITIONS: Tuple[str, ...] = (
    EQUALS,
    NOT_EQUALS,
    IN,
    NOT_IN,
    CONTAINS,
    CAPABILITY,
    DISTINCT_AT_LEAST,
    AT_LEAST,
    AT_MOST,
    AT_MOST_FIELD,
)
BLANK_PASS, BLANK_FAIL = "pass", "fail"
# A score beside a failed rule is never the full mark, and one beside a passed
# rule is never nothing, whatever the rounding comes to.
HIGHEST_WITH_A_FAILURE, LOWEST_WITH_A_PASS = 99, 1

MAX_RULES = 200
MAX_FILE_BYTES = 256 * 1024
MAX_ID_LENGTH = 32
MAX_TITLE_LENGTH = 120
MAX_TEXT_LENGTH = 400
MAX_LIST_LENGTH = 50
MAX_WEIGHT = 10
MAX_FAILING_SAMPLE = 10
MAX_REQUIRES = 5
MAX_DISTINCT = 100

APPLICATION_FIELD = "dog_tag_apm"
APPLICATIONS_FIELD = "dog_tag_apm_all"

_RULE_KEYS = frozenset(
    {
        "id",
        "title",
        "wafPillar",
        "nistTechnique",
        "nistObjectives",
        "field",
        "condition",
        "appliesTo",
        "requires",
        "passRequires",
        "separator",
        "within",
        "notAssessedValues",
        "blank",
        "weight",
        "remediation",
    }
)


_FILE_KEYS = frozenset({"schemaVersion", "rules"})
_APPLIES_KEYS = ("sources", "resourceTypes")
# Fields a connector or a posture step writes on a node without a field of
# Ardoq's to hold them: the Kubernetes workload's replica count, and whether the
# rotation view holds the application to a rotation interval.
UNMAPPED_FIELDS = frozenset({"replicas", "in_rotation_scope"})

# The capabilities the library describes for a node's product; None when it
# describes none for it.
Defined = Callable[[ResourceNode], Optional[FrozenSet[str]]]


class ScorecardRuleError(ValueError):
    """The rule file does not say what a rule file may say."""


def _registered_types(registry: Mapping[str, str]) -> Iterable[Tuple[str, str]]:
    """The source and the type each ``Source_Type_depth`` key of ``registry`` names."""
    for key in registry:
        source, _, rest = key.partition("_")
        name, _, depth = rest.rpartition("_")
        if source and name and is_ascii_digits(depth):
            yield source, name.lower()


@dataclass(frozen=True)
class Vocabulary:
    """What a rule may name: the fields something writes on a node, the sources
    and the resource types. A rule that names anything else would never be
    judged, and would read as a rule nothing fails."""

    fields: FrozenSet[str]
    sources: FrozenSet[str]
    resource_types: FrozenSet[str]

    @classmethod
    def of(
        cls, attribute_registry: Mapping[str, str], type_registry: Mapping[str, str]
    ) -> "Vocabulary":
        """The package's own names, and those the two registries add."""
        typed = [*_registered_types(DEFAULT_TYPE_REGISTRY), *_registered_types(type_registry)]
        return cls(
            fields=frozenset(DEFAULT_ATTRIBUTE_REGISTRY)
            | frozenset(attribute_registry)
            | UNMAPPED_FIELDS,
            sources=frozenset(source for source, _ in typed)
            | frozenset(source for source, _ in NAMED_PRODUCTS),
            resource_types=frozenset(name for _, name in typed)
            | frozenset(name for _, name in NAMED_PRODUCTS),
        )


PACKAGE_VOCABULARY = Vocabulary.of({}, {})


@dataclass(frozen=True)
class Rule:
    """One check: the field it reads, what passes, and what it is evidence for."""

    id: str
    title: str
    pillar: str
    technique: str
    objectives: Tuple[str, ...]
    field: str
    condition: str
    expected: object
    sources: FrozenSet[str]
    resource_types: FrozenSet[str]
    not_assessed: FrozenSet[str]
    blank: str
    weight: int
    remediation: str
    requires: Tuple[Tuple[str, object], ...] = ()
    # What a resource must also carry for a pass to stand. A failure stands
    # without it: what is known to be wrong is not undone by what is not known.
    pass_requires: Tuple[Tuple[str, object], ...] = ()
    separator: str = ""
    # What a rule that counts over resources counts within: each resource type
    # of the application on its own, or (empty) all its resources together.
    within: str = ""

    @property
    def fields_read(self) -> FrozenSet[str]:
        """Every field the rule's verdict rests on."""
        other = (str(self.expected),) if self.condition == AT_MOST_FIELD else ()
        named = (name for name, _ in (*self.requires, *self.pass_requires))
        return frozenset((self.field, *named, *other))

    @property
    def is_across_resources(self) -> bool:
        """Whether the rule is judged once over an application's resources
        together, not on each of them."""
        return self.condition == DISTINCT_AT_LEAST

    def applies_to(self, node: ResourceNode) -> bool:
        if self.sources and node.source not in self.sources:
            return False
        return not self.resource_types or node.resource_type.lower() in self.resource_types

    def reads(self, node: ResourceNode) -> bool:
        """Whether ``node`` is one the rule is for and carries its field, with
        everything the rule requires of it. A field that was never written is
        not an empty one: the rule says nothing of such a node."""
        fields = node.extra_fields
        if not self.applies_to(node) or fields.get(self.field) is None:
            return False
        return _carries(node, self.requires)

    def _passes(self, node: ResourceNode) -> Optional[bool]:
        """A pass, where ``node`` carries what a pass requires; otherwise the
        rule cannot be judged on it."""
        return True if _carries(node, self.pass_requires) else None

    def judge(self, node: ResourceNode, defined: Optional[Defined] = None) -> Optional[bool]:
        """Whether ``node`` passes; None when the rule cannot be judged on it."""
        if self.is_across_resources:
            result = _spread(self, [node])
            return result.assessed == result.passed if result.assessed else None
        if not self.reads(node):
            return None
        value: object = node.extra_fields[self.field]
        if self.condition == CAPABILITY:
            # A list of the capabilities in use, empty when none is: what the
            # library does not describe for this product was never looked for.
            described = defined(node) if defined is not None else None
            if described is None or self.expected not in described:
                return None
            if not isinstance(value, (list, tuple)):
                return None
            return self._passes(node) if self.expected in cast(Sequence[object], value) else False
        if _is_empty(value):
            if not self.blank:
                return None
            return self._passes(node) if self.blank == BLANK_PASS else False
        if isinstance(value, str) and value.strip().lower() in self.not_assessed:
            return None
        verdict = _holds(self.condition, self.expected, value, node.extra_fields)
        return self._passes(node) if verdict else verdict


def _carries(node: ResourceNode, wanted: Sequence[Tuple[str, object]]) -> bool:
    """Whether ``node`` carries each field of ``wanted`` with the value given."""
    fields = node.extra_fields
    return all(
        fields.get(name) is not None and _same(fields[name], value) for name, value in wanted
    )


@dataclass(frozen=True)
class RuleBook:
    """The rules, in the order the file gives them."""

    rules: Tuple[Rule, ...]

    @property
    def fields_read(self) -> FrozenSet[str]:
        """Every field some rule's verdict rests on."""
        return frozenset(name for rule in self.rules for name in rule.fields_read)


@dataclass(frozen=True)
class RuleResult:
    """A rule over one application's resources."""

    rule: Rule
    assessed: int
    passed: int
    failing: Tuple[str, ...]

    @property
    def is_assessed(self) -> bool:
        return self.assessed > 0

    @property
    def is_failed(self) -> bool:
        return self.assessed > self.passed

    @property
    def share(self) -> float:
        return self.passed / self.assessed if self.assessed else 0.0


@dataclass(frozen=True)
class Scorecard:
    """An application's results, and the scores they come to."""

    application: str
    resources: int
    results: Tuple[RuleResult, ...]

    def _score(self, results: Iterable[RuleResult]) -> Optional[int]:
        assessed = [r for r in results if r.is_assessed]
        weight = sum(r.rule.weight for r in assessed)
        if not weight:
            return None
        score = round(100 * sum(r.rule.weight * r.share for r in assessed) / weight)
        if any(r.is_failed for r in assessed):
            score = min(score, HIGHEST_WITH_A_FAILURE)
        if any(r.passed for r in assessed):
            score = max(score, LOWEST_WITH_A_PASS)
        return score

    def pillar_score(self, pillar: str) -> Optional[int]:
        return self._score(r for r in self.results if r.rule.pillar == pillar)

    def objective_score(self, objective: str) -> Optional[int]:
        return self._score(r for r in self.results if objective in r.rule.objectives)

    @property
    def waf_score(self) -> Optional[int]:
        return self._score(self.results)

    @property
    def nist_score(self) -> Optional[int]:
        return self._score(r for r in self.results if r.rule.objectives)

    @property
    def failed(self) -> Tuple[RuleResult, ...]:
        return tuple(r for r in self.results if r.is_failed)

    @property
    def passed(self) -> Tuple[RuleResult, ...]:
        return tuple(r for r in self.results if r.is_assessed and not r.is_failed)

    @property
    def not_assessed(self) -> Tuple[RuleResult, ...]:
        return tuple(r for r in self.results if not r.is_assessed)

    @property
    def assessed_percent(self) -> int:
        """The share of the rules that could be judged at all."""
        if not self.results:
            return 0
        return round(100 * (len(self.results) - len(self.not_assessed)) / len(self.results))

    def pillars_not_assessed(self) -> Tuple[str, ...]:
        return tuple(p for p in WAF_PILLARS if self.pillar_score(p) is None)

    def objectives_not_assessed(self) -> Tuple[str, ...]:
        return tuple(o for o in NIST_OBJECTIVES if self.objective_score(o) is None)

    def techniques_evidenced(self) -> Tuple[str, ...]:
        """The techniques at least one rule that passes is evidence of. A rule
        that fails shows the technique is missing, not that it is in use."""
        seen = {r.rule.technique for r in self.passed if r.rule.technique}
        return tuple(t for t in NIST_TECHNIQUES if t in seen)


def _number(value: object) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return finite_float(value)
    if isinstance(value, str):
        # The space about it is taken off here, as it always was.
        return ascii_number(value.strip())
    return None


def _same(left: object, right: object) -> bool:
    if isinstance(left, str) and isinstance(right, str):
        return left.strip().lower() == right.strip().lower()
    return type(left) is type(right) and left == right


def _is_empty(value: object) -> bool:
    """Whether a field that was written holds nothing."""
    if isinstance(value, str):
        return not value.strip()
    return isinstance(value, (list, tuple)) and not cast(Sequence[object], value)


def _items(value: object) -> List[object]:
    """A list's members; anything else is one item. A text is never split here:
    a name may hold a comma."""
    if isinstance(value, (list, tuple)):
        return list(cast(Sequence[object], value))
    return [value]


def _holds(
    condition: str, expected: object, value: object, fields: Mapping[str, Any]
) -> Optional[bool]:
    """Whether ``value`` meets the check; None when a number the check compares
    is missing or is not a number, which is neither a pass nor a failure."""
    if condition == EQUALS:
        return _same(value, expected)
    if condition == NOT_EQUALS:
        return not _same(value, expected)
    if condition in (IN, NOT_IN):
        found = any(_same(value, option) for option in _items(expected))
        return found if condition == IN else not found
    if condition == CONTAINS:
        return any(_same(item, expected) for item in _items(value))
    number = _number(value)
    limit = _number(fields.get(str(expected)) if condition == AT_MOST_FIELD else expected)
    if number is None or limit is None:
        return None
    return number >= limit if condition == AT_LEAST else number <= limit


def _parts(rule: Rule, value: object) -> List[str]:
    """The values ``value`` names for a rule that counts distinct ones: a list's
    members, or a text's parts when the rule says what separates them."""
    if isinstance(value, str) and rule.separator:
        found: List[object] = list(value.split(rule.separator))
    else:
        found = _items(value)
    texts = [str(item).strip().lower() for item in found if item is not None]
    return [text for text in texts if text and text not in rule.not_assessed]


def _spread(rule: Rule, nodes: Sequence[ResourceNode]) -> "RuleResult":
    """A rule that counts distinct values over ``nodes``: assessed on those that
    carry a value, and passed by all of a group or by none of it. The group is
    every node together, or each resource type on its own when the rule counts
    within a type: one type spread over two zones says nothing of another that
    runs in one."""
    wanted = int(_number(rule.expected) or 0)
    groups: Dict[str, Tuple[set[str], List[str]]] = {}
    for node in nodes:
        parts = _parts(rule, node.extra_fields[rule.field]) if rule.reads(node) else []
        if parts:
            key = node.resource_type.lower() if rule.within == WITHIN_RESOURCE_TYPE else ""
            distinct, counted = groups.setdefault(key, (set(), []))
            distinct.update(parts)
            counted.append(node.name)
    if not groups or wanted < 1:
        return RuleResult(rule, 0, 0, ())
    assessed, passed = 0, 0
    failing: List[str] = []
    for distinct, counted in groups.values():
        assessed += len(counted)
        if len(distinct) >= wanted:
            passed += len(counted)
        else:
            failing.extend(counted)
    return RuleResult(rule, assessed, passed, tuple(failing[:MAX_FAILING_SAMPLE]))


def _text(entry: Mapping[str, Any], key: str, limit: int, where: str, required: bool = True) -> str:
    value: object = entry.get(key)
    if value is None and not required:
        return ""
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ScorecardRuleError(f"{where}: {key} must be text of 1 to {limit} characters")
    return value.strip()


def _texts(value: object, what: str, where: str) -> Tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(cast(List[object], value)) > MAX_LIST_LENGTH:
        raise ScorecardRuleError(f"{where}: {what} must be a list of at most {MAX_LIST_LENGTH}")
    items: List[str] = []
    for item in cast(List[object], value):
        if not isinstance(item, str) or not item.strip() or len(item) > MAX_TITLE_LENGTH:
            raise ScorecardRuleError(f"{where}: {what} holds something that is not a short text")
        items.append(item.strip())
    return tuple(items)


def _condition(entry: Mapping[str, Any], where: str) -> Tuple[str, object]:
    condition: object = entry.get("condition")
    if not isinstance(condition, dict):
        raise ScorecardRuleError(f"{where}: condition must name exactly one check")
    checks = cast(Dict[str, Any], condition)
    if len(checks) != 1:
        raise ScorecardRuleError(f"{where}: condition must name exactly one check")
    kind, expected = next(iter(checks.items()))
    if kind not in CONDITIONS:
        raise ScorecardRuleError(f"{where}: condition must be one of {', '.join(CONDITIONS)}")
    if kind in (IN, NOT_IN):
        options = list(_texts(expected, kind, where))
        if not options:
            raise ScorecardRuleError(f"{where}: {kind} needs at least one value")
        return kind, options
    if kind == DISTINCT_AT_LEAST:
        if type(expected) is not int or not 1 <= expected <= MAX_DISTINCT:
            raise ScorecardRuleError(
                f"{where}: {kind} needs a whole number from 1 to {MAX_DISTINCT}"
            )
    elif kind in (AT_LEAST, AT_MOST):
        if _number(expected) is None or isinstance(expected, str):
            raise ScorecardRuleError(f"{where}: {kind} needs a number")
    elif kind in (AT_MOST_FIELD, CAPABILITY):
        if not isinstance(expected, str) or not expected.strip():
            raise ScorecardRuleError(f"{where}: {kind} needs a name")
        return kind, expected.strip()
    elif not isinstance(expected, (str, bool, int, float)):
        raise ScorecardRuleError(f"{where}: {kind} needs a text, a number or true or false")
    return kind, expected


def _applies_to(rule: Mapping[str, Any], where: str) -> Tuple[FrozenSet[str], FrozenSet[str]]:
    """The sources and the resource types a rule is for. A rule for everything
    leaves ``appliesTo`` out; one that is there must narrow the rule."""
    if "appliesTo" not in rule:
        return frozenset(), frozenset()
    applies: object = rule["appliesTo"]
    if not isinstance(applies, dict) or not applies:
        raise ScorecardRuleError(f"{where}: appliesTo must hold sources, resourceTypes or both")
    applies_to = cast(Dict[str, Any], applies)
    if set(applies_to) - set(_APPLIES_KEYS):
        raise ScorecardRuleError(f"{where}: appliesTo may hold sources and resourceTypes")
    named: List[FrozenSet[str]] = []
    for key in _APPLIES_KEYS:
        names = _texts(applies_to.get(key), key, where)
        if key in applies_to and not names:
            raise ScorecardRuleError(f"{where}: {key} needs at least one name")
        named.append(frozenset(names))
    return named[0], frozenset(name.lower() for name in named[1])


def _requires(
    rule: Mapping[str, Any], where: str, key: str = "requires"
) -> Tuple[Tuple[str, object], ...]:
    """The fields, and the value of each, a resource must carry to be judged
    (``requires``) or for a pass to stand (``passRequires``)."""
    if key not in rule:
        return ()
    requires: object = rule[key]
    if not isinstance(requires, dict) or not 1 <= len(cast(Dict[str, Any], requires)) <= (
        MAX_REQUIRES
    ):
        raise ScorecardRuleError(f"{where}: {key} must hold 1 to {MAX_REQUIRES} fields")
    wanted: List[Tuple[str, object]] = []
    for name, value in cast(Dict[str, Any], requires).items():
        if not name.strip() or not isinstance(value, (str, bool, int, float)) or value == "":
            raise ScorecardRuleError(
                f"{where}: {key} gives each field a text, a number or true or false"
            )
        wanted.append((name.strip(), cast(object, value)))
    return tuple(wanted)


def _check_names(rule: Rule, vocabulary: Vocabulary) -> None:
    """Refuses a rule that names a field, a source or a resource type nothing
    writes: it would never be judged."""
    where = f"rule {rule.id}"
    fields = [rule.field, *(name for name, _ in (*rule.requires, *rule.pass_requires))]
    if rule.condition == AT_MOST_FIELD:
        fields.append(str(rule.expected))
    for name in fields:
        if name not in vocabulary.fields:
            raise ScorecardRuleError(f"{where}: no source writes a field named {name}")
    for source in sorted(rule.sources - vocabulary.sources):
        raise ScorecardRuleError(f"{where}: there is no source named {source}")
    for name in sorted(rule.resource_types - vocabulary.resource_types):
        raise ScorecardRuleError(f"{where}: no source has a resource type named {name}")


def _rule(entry: object, position: int) -> Rule:
    where = f"rule {position}"
    if not isinstance(entry, dict):
        raise ScorecardRuleError(f"{where}: must be an object")
    rule = cast(Dict[str, Any], entry)
    unknown = sorted(set(rule) - _RULE_KEYS)
    if unknown:
        raise ScorecardRuleError(f"{where}: unknown key {unknown[0]}")
    rule_id = _text(rule, "id", MAX_ID_LENGTH, where)
    where = f"rule {rule_id}"
    pillar = _text(rule, "wafPillar", MAX_TITLE_LENGTH, where)
    if pillar not in WAF_PILLARS:
        raise ScorecardRuleError(f"{where}: wafPillar must be one of {', '.join(WAF_PILLARS)}")
    technique = _text(rule, "nistTechnique", MAX_TITLE_LENGTH, where, required=False)
    if technique and technique not in NIST_TECHNIQUES:
        raise ScorecardRuleError(f"{where}: nistTechnique is not a technique of SP 800-160")
    objectives = _texts(rule.get("nistObjectives"), "nistObjectives", where)
    if any(objective not in NIST_OBJECTIVES for objective in objectives):
        raise ScorecardRuleError(f"{where}: nistObjectives holds no objective of SP 800-160")
    if technique and not objectives:
        raise ScorecardRuleError(f"{where}: a rule with a technique names its objectives too")
    for objective in objectives:
        if technique and objective not in TECHNIQUE_OBJECTIVES[technique]:
            raise ScorecardRuleError(
                f"{where}: SP 800-160 does not give {technique} as a way to achieve {objective}"
            )
    sources, resource_types = _applies_to(rule, where)
    blank = _text(rule, "blank", 8, where, required=False)
    if blank not in ("", BLANK_PASS, BLANK_FAIL):
        raise ScorecardRuleError(f"{where}: blank must be {BLANK_PASS} or {BLANK_FAIL}")
    weight: object = rule.get("weight", 1)
    if isinstance(weight, bool) or not isinstance(weight, int) or not 1 <= weight <= MAX_WEIGHT:
        raise ScorecardRuleError(f"{where}: weight must be a whole number from 1 to {MAX_WEIGHT}")
    kind, expected = _condition(rule, where)
    field = _text(rule, "field", MAX_TITLE_LENGTH, where)
    if kind == CAPABILITY and field != CAPABILITIES_FIELD:
        raise ScorecardRuleError(f"{where}: {CAPABILITY} reads the field {CAPABILITIES_FIELD}")
    separator: object = rule.get("separator", "")
    if not isinstance(separator, str) or (
        "separator" in rule and (len(separator) != 1 or separator.isspace())
    ):
        raise ScorecardRuleError(f"{where}: separator must be one character that is not a space")
    if separator and kind != DISTINCT_AT_LEAST:
        raise ScorecardRuleError(f"{where}: separator belongs to {DISTINCT_AT_LEAST} only")
    within: object = rule.get("within", "")
    if within not in ("", WITHIN_RESOURCE_TYPE) or ("within" in rule and not within):
        raise ScorecardRuleError(f"{where}: within must be {WITHIN_RESOURCE_TYPE}")
    if within and kind != DISTINCT_AT_LEAST:
        raise ScorecardRuleError(f"{where}: within belongs to {DISTINCT_AT_LEAST} only")
    pass_requires = _requires(rule, where, "passRequires")
    if pass_requires and kind == DISTINCT_AT_LEAST:
        # Judged over resources together: there is no one resource to ask.
        raise ScorecardRuleError(f"{where}: passRequires does not go with {DISTINCT_AT_LEAST}")
    if {name for name, _ in pass_requires} & {name for name, _ in _requires(rule, where)}:
        raise ScorecardRuleError(f"{where}: a field is in requires or in passRequires, not both")
    if blank and kind in (CAPABILITY, DISTINCT_AT_LEAST):
        raise ScorecardRuleError(f"{where}: blank does not belong to {kind}")
    return Rule(
        id=rule_id,
        title=_text(rule, "title", MAX_TITLE_LENGTH, where),
        pillar=pillar,
        technique=technique,
        objectives=objectives,
        field=field,
        condition=kind,
        expected=expected,
        sources=sources,
        resource_types=resource_types,
        not_assessed=frozenset(
            name.lower()
            for name in _texts(rule.get("notAssessedValues"), "notAssessedValues", where)
        ),
        blank=blank,
        weight=weight,
        remediation=_text(rule, "remediation", MAX_TEXT_LENGTH, where),
        requires=_requires(rule, where),
        pass_requires=pass_requires,
        separator=separator,
        within=str(within),
    )


def _unique_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """A JSON object, refused when it gives a key twice: the later value would
    silently replace the one a reader sees first."""
    found: Dict[str, Any] = {}
    for key, value in pairs:
        if key in found:
            raise ScorecardRuleError(f"the rule file gives the key {key} twice in one object")
        found[key] = value
    return found


def load_rule_book(text: str, vocabulary: Optional[Vocabulary] = None) -> RuleBook:
    """The rules ``text`` holds; raises ScorecardRuleError on anything it may not
    hold. ``vocabulary`` is what a rule may name: the package's own when none is
    given."""
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise ScorecardRuleError(f"the rule file is larger than {MAX_FILE_BYTES} bytes")
    try:
        document: object = json.loads(text, object_pairs_hook=_unique_keys)
    except ScorecardRuleError:
        raise
    except ValueError as e:
        raise ScorecardRuleError("the rule file is not JSON") from e
    if not isinstance(document, dict):
        raise ScorecardRuleError("the rule file must be an object")
    body = cast(Dict[str, Any], document)
    unknown = sorted(set(body) - _FILE_KEYS)
    if unknown:
        raise ScorecardRuleError(f"the rule file has an unknown key {unknown[0]}")
    # True equals 1 in Python; a version is a whole number and nothing else.
    if type(body.get("schemaVersion")) is not int or body["schemaVersion"] != SCHEMA_VERSION:
        raise ScorecardRuleError(f"schemaVersion must be {SCHEMA_VERSION}")
    entries: object = body.get("rules")
    if not isinstance(entries, list) or not 1 <= len(cast(List[object], entries)) <= MAX_RULES:
        raise ScorecardRuleError(f"rules must be a list of 1 to {MAX_RULES}")
    listed = cast(List[object], entries)
    rules = tuple(_rule(entry, position) for position, entry in enumerate(listed, start=1))
    # A finding's ID is built from the rule's in lower case, so two rules that
    # differ only in case would be one finding.
    seen: set[str] = set()
    for rule in rules:
        if rule.id.lower() in seen:
            raise ScorecardRuleError(f"rule {rule.id} is in the file twice")
        seen.add(rule.id.lower())
        _check_names(rule, vocabulary or PACKAGE_VOCABULARY)
    return RuleBook(rules)


def packaged_rule_book(vocabulary: Optional[Vocabulary] = None) -> RuleBook:
    """The rules that ship with the package."""
    text = resources.files(__package__ or "ardoq_sync.architecture").joinpath(RULES_FILE)
    return load_rule_book(text.read_text(encoding="utf-8"), vocabulary)


def applications_of(node: ResourceNode) -> Tuple[str, ...]:
    """The applications ``node`` is tagged with."""
    tags: object = node.extra_fields.get(APPLICATIONS_FIELD)
    if isinstance(tags, (list, tuple)) and tags:
        return tuple(str(tag) for tag in cast(Sequence[object], tags) if tag)
    tag: object = node.extra_fields.get(APPLICATION_FIELD)
    return (tag,) if isinstance(tag, str) and tag else ()


def score_application(
    book: RuleBook,
    application: str,
    nodes: Sequence[ResourceNode],
    defined: Optional[Defined] = None,
) -> Scorecard:
    """``application``'s scorecard over ``nodes``, its resources. ``defined`` says
    which capabilities the product reference library describes for a resource;
    without it no capability rule is assessed."""
    results: List[RuleResult] = []
    for rule in book.rules:
        if rule.is_across_resources:
            results.append(_spread(rule, nodes))
            continue
        assessed, passed = 0, 0
        failing: List[str] = []
        for node in nodes:
            verdict = rule.judge(node, defined)
            if verdict is None:
                continue
            assessed += 1
            if verdict:
                passed += 1
            elif len(failing) < MAX_FAILING_SAMPLE:
                failing.append(node.name)
        results.append(RuleResult(rule, assessed, passed, tuple(failing)))
    return Scorecard(application, len(nodes), tuple(results))


def scorecards(
    book: RuleBook,
    trees: Mapping[str, Sequence[ResourceNode]],
    defined: Optional[Defined] = None,
) -> List[Scorecard]:
    """A scorecard for every application the nodes of ``trees`` are tagged with,
    in the order of the applications' tags."""
    by_application: Dict[str, List[ResourceNode]] = {}
    for source in sorted(trees):
        for node in trees[source]:
            for application in applications_of(node):
                by_application.setdefault(application, []).append(node)
    return [
        score_application(book, application, by_application[application], defined)
        for application in sorted(by_application)
    ]
