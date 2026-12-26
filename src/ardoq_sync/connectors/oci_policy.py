"""What an Oracle Cloud policy statement grants and which resources a dynamic
group's matching rule admits (ADR 0056).

Pure functions over text: no request is made here. A statement is read by the
grammar Oracle documents (``Allow <subject> to <verb> <resource-type> in
<location> where <conditions>``) and classed by its verb, its resource type and
whether it reaches the whole tenancy. A matching rule is resolved only when it
is one of the forms that name resources by their OCID, their type or their
compartment; any other rule is said to be unresolved, never guessed at.
"""

import re
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.connectors.identity_values import address_free_text
from ardoq_sync.utils.bounded_lists import joined_within
from ardoq_sync.utils.text import without_userinfo, words_within

MAX_STATEMENT_LENGTH = 256
# A rule or a statement longer than this is not parsed: it is not one of ours to class.
MAX_PARSED_LENGTH = 8000
MAX_RULE_CONDITIONS = 200

GROUP = "group"
DYNAMIC_GROUP = "dynamic-group"
SERVICE = "service"
ANY_USER = "any-user"
ANY_GROUP = "any-group"
# The subjects that stand for every principal of the tenancy.
EVERYONE = frozenset({ANY_USER, ANY_GROUP})

ALLOW = "allow"
ADMIT = "admit"
ENDORSE = "endorse"

TENANCY = "tenancy"
COMPARTMENT = "compartment"
# Another tenancy, as an endorse statement names it.
ELSEWHERE = "elsewhere"
# A compartment named where the tenancy's own name was not read: it may be the
# root compartment, which is the tenancy.
UNCLEAR = "unclear"

HIGH = "high"
BROAD_READ = "broad read"
STANDARD = "standard"
# A statement that lists permissions in braces: what they allow is not classed.
UNKNOWN = "unknown"

ALL_RESOURCES = "all-resources"
# The resource types that decide who may do what: whoever manages one of them
# over the tenancy can grant itself everything else.
GOVERNING_TYPES = frozenset(
    {
        "policies",
        "users",
        "groups",
        "dynamic-groups",
        "domains",
        "credentials",
        "identity-providers",
        "authentication-policies",
    }
)
_CHANGING_VERBS = frozenset({"use", "manage"})
# The governing types whose ``use`` already changes who may do what. Oracle's
# permission table gives ``use dynamic-groups`` DYNAMIC_GROUP_UPDATE, which
# rewrites a matching rule and so admits any resource to the group's rights. Of
# the others, ``use`` adds nothing to ``read`` for policies, credentials,
# identity providers and authentication policies; for users and groups it adds
# the update that moves a user between groups only when both are held
# (``membership_control``).
_USE_GOVERNS = frozenset({"dynamic-groups"})
# The type that lets its holder apply a defined tag. Where a statement's
# condition reads a tag, whoever applies tags decides who that statement admits.
TAG_NAMESPACES = "tag-namespaces"

_SPACE = re.compile(r"\s+")
# A condition on a user's name: its value is a person's sign-in name. Whatever
# follows the variable is taken for the value, in a documented form or not, as
# far as the comma or brace that ends the condition: first what a pair of
# quotes, slashes or brackets holds, a comma in it included, then the rest. No
# part can match where the part before it could, so the work is linear.
_USER_NAME = re.compile(
    r"(?i)(\buser\.name\b\s*(?:!?=|not\s+in\b|in\b)?\s*)"
    r"(?:'[^']*'|\"[^\"]*\"|/[^/]*/|\([^)]*\))?[^,}]*"
)
_TAG_CONDITION = re.compile(r"(?i)\.tag\.")
_EFFECT = re.compile(r"(?i)^(allow|admit|endorse|define|deny)\b\s*(.*)$")
_GRANT = re.compile(
    r"(?i)^(?P<subject>.+?)\s+to\s+"
    r"(?:(?P<verb>inspect|read|use|manage)\s+(?P<resource>[\w-]+)|(?P<permissions>\{[^{}]*\}))"
    r"\s+in\s+(?P<location>.+?)(?:\s+where\s+(?P<where>.+))?$"
)
_SUBJECT = re.compile(r"(?i)^(group|dynamic-group|service|resource)\s+(.+)$")
# A subject keyword where a name is expected: ``group A, group B`` is not the
# documented form, which gives the keyword once (``group A, B``).
_KEYWORD_AGAIN = re.compile(r"(?i)^(group|dynamic-group|service|resource)\s|^any-(user|group)$")
_OF_TENANCY = re.compile(r"(?i)\s+of\s+tenancy\s+\S+$")


def shown(statement: str) -> str:
    """``statement`` as it is kept: on one line, cut between two words where
    it is longer than is kept (ADR 0067), with no address, no user's name and
    no character that is not printed in it. It is cut to the
    length that is parsed before anything else is done, so the work is bounded
    whatever the length of the text."""
    return words_within(_readable(statement), MAX_STATEMENT_LENGTH)


def _readable(text: str) -> str:
    """``text`` on one line with no address, no user's name and no character
    that is not printed, not yet cut to what is kept."""
    spaced = without_userinfo(_SPACE.sub(" ", text[:MAX_PARSED_LENGTH]))
    cleaned = address_free_text(spaced, MAX_PARSED_LENGTH)
    return _USER_NAME.sub(r"\1<name>", cleaned)


def shown_rule(rule: str) -> str:
    """A dynamic group's matching rule as it is kept. A rule is a list of
    clauses with a comma between them and often no space in it, so one longer
    than is kept is cut between two clauses, never inside an OCID, and ends
    with the count of the clauses left out (ADR 0067)."""
    text = _readable(rule)
    if len(text) <= MAX_STATEMENT_LENGTH:
        return text
    return joined_within(text.split(","), MAX_STATEMENT_LENGTH, separator=",")


@dataclass(frozen=True)
class Root:
    """The tenancy as a statement may name it: by its OCID, or by its name, as
    the root compartment. ``named`` False is a name that could not be read."""

    ocid: str = ""
    name: str = ""
    named: bool = True


# No tenancy to compare a location with: every compartment is then a compartment.
NO_ROOT = Root()


@dataclass(frozen=True)
class Subject:
    """One group, dynamic group or service a statement names, by name or by OCID."""

    name: str = ""
    domain: str = ""
    ocid: str = ""


@dataclass(frozen=True)
class Grant:
    """What one statement grants: to whom, to do what, on what and where."""

    effect: str
    kind: str
    subjects: Tuple[Subject, ...]
    verb: str
    resource: str
    scope: str
    text: str
    policy: str = ""
    # Whether the subjects are of another tenancy, as an admit statement's are.
    foreign: bool = False
    # Whether a ``where`` narrows it, and whether that condition reads a tag.
    conditional: bool = False
    tag_condition: bool = False

    @property
    def level(self) -> str:
        if not self.verb or self.scope == UNCLEAR:
            return UNKNOWN
        if self.effect == ENDORSE or self.scope != TENANCY:
            return STANDARD
        if self.resource == ALL_RESOURCES:
            if self.verb in _CHANGING_VERBS:
                return HIGH
            return BROAD_READ if self.verb == "read" else STANDARD
        if self.resource in GOVERNING_TYPES and self.verb == "manage":
            return HIGH
        if self.resource in _USE_GOVERNS and self.verb in _CHANGING_VERBS:
            return HIGH
        return STANDARD

    @property
    def applies_tags(self) -> bool:
        """Whether it lets its holder apply defined tags across the tenancy."""
        return (
            self.effect != ENDORSE
            and self.scope == TENANCY
            and self.resource == TAG_NAMESPACES
            and self.verb in _CHANGING_VERBS
        )

    @property
    def sees_everything(self) -> bool:
        """Whether it shows its holder every resource of the tenancy: any verb
        on all resources, over the tenancy, with no condition."""
        return (
            self.effect == ALLOW
            and not self.foreign
            and self.scope == TENANCY
            and self.resource == ALL_RESOURCES
            and bool(self.verb)
            and not self.conditional
        )

    def names(self, kind: str, name: str, ocid: str) -> bool:
        """Whether the statement names the group or dynamic group ``name``. A name
        qualified by an identity domain other than the default one is another
        domain's group."""
        if self.foreign or self.kind != kind:
            return False
        for subject in self.subjects:
            if subject.ocid:
                if subject.ocid.lower() == ocid.lower():
                    return True
            elif subject.name.lower() == name.lower() and subject.domain.lower() in ("", "default"):
                return True
        return False

    @property
    def everyone(self) -> bool:
        return not self.foreign and self.kind in EVERYONE


SubjectKey = Tuple[str, str, str]


def subject_keys(kind: str, name: str, ocid: str) -> Tuple[SubjectKey, ...]:
    """The keys under which ``GrantIndex`` holds the grants that name this group
    or dynamic group: by its OCID and by its name."""
    keys: List[SubjectKey] = []
    if ocid:
        keys.append((kind, "id", ocid.lower()))
    keys.append((kind, "name", name.lower()))
    return tuple(keys)


class GrantIndex:
    """The grants of every policy read, by the groups and dynamic groups they
    name, so that finding an identity's grants costs what it holds and not a
    pass over every grant: with thousands of groups and thousands of statements
    that pass, made for each group, is the product of the two.

    It answers exactly as ``Grant.names`` does: a grant of another tenancy names
    nobody here, an OCID is compared whatever its case, and a name qualified by
    an identity domain other than the default one is another domain's group."""

    def __init__(self, grants: Sequence[Grant]) -> None:
        self._held: Dict[SubjectKey, List[int]] = {}
        self._grants = list(grants)
        for position, grant in enumerate(self._grants):
            for key in grant_keys(grant):
                held = self._held.setdefault(key, [])
                if not held or held[-1] != position:
                    held.append(position)

    def named(self, kind: str, name: str, ocid: str) -> List[Grant]:
        """The grants that name the group or dynamic group, in the order read."""
        positions: Set[int] = set()
        for key in subject_keys(kind, name, ocid):
            positions.update(self._held.get(key, ()))
        return [self._grants[position] for position in sorted(positions)]


def grant_keys(grant: Grant) -> List[SubjectKey]:
    """The index keys of the groups and dynamic groups ``grant`` names."""
    if grant.foreign:
        return []
    keys: List[SubjectKey] = []
    for subject in grant.subjects:
        if subject.ocid:
            keys.append((grant.kind, "id", subject.ocid.lower()))
        elif subject.domain.lower() in ("", "default"):
            keys.append((grant.kind, "name", subject.name.lower()))
    return keys


@dataclass(frozen=True)
class Parsed:
    """The statements of the policies read: the grants among them, how many deny
    and how many could not be read as the documented grammar."""

    grants: Tuple[Grant, ...] = ()
    denies: int = 0
    unread: int = 0


def _unquoted(text: str) -> str:
    text = text.strip()
    return text[1:-1] if len(text) > 1 and text[0] == text[-1] == "'" else text


def _subjects(listed: str) -> Optional[Tuple[Subject, ...]]:
    found: List[Subject] = []
    for item in listed.split(","):
        item = item.strip()
        if not item or _KEYWORD_AGAIN.match(item):
            return None
        if item.lower().startswith("id "):
            found.append(Subject(ocid=item[3:].strip()))
            continue
        domain, slash, name = item.rpartition("/")
        name = _unquoted(name)
        if not name:
            return None
        found.append(Subject(name=name, domain=_unquoted(domain) if slash else ""))
    return tuple(found)


def _scope(location: str, keyword: str, root: Root) -> Optional[str]:
    """Where a statement reaches; None when the location is not the documented
    form for a statement that starts with ``keyword``."""
    words = location.lower().split()
    if words == [TENANCY]:
        return TENANCY
    if words and words[0] == COMPARTMENT:
        if len(words) == 3 and words[1] == "id":
            return TENANCY if root.ocid and words[2] == root.ocid.lower() else COMPARTMENT
        if len(words) != 2 or words[1] == "id":
            return None
        # The root compartment carries the tenancy's name.
        if not root.named and ":" not in words[1]:
            return UNCLEAR
        return TENANCY if root.name and words[1] == root.name.lower() else COMPARTMENT
    # Another tenancy is named only where access crosses tenancies.
    if keyword == ENDORSE and (
        words == ["any-tenancy"] or (len(words) == 2 and words[0] == TENANCY)
    ):
        return ELSEWHERE
    return None


def parse_statement(statement: str, policy: str = "", root: Root = NO_ROOT) -> Optional[Grant]:
    """The grant ``statement`` makes; None when it grants nothing (a definition or
    a denial) or is not the documented grammar. ``classify`` tells the two apart."""
    return _parse(statement, policy, root)[0]


def _parse(statement: str, policy: str, root: Root) -> Tuple[Optional[Grant], str]:
    """The grant, and "grant", "deny", "define" or "unread"."""
    if len(statement) > MAX_PARSED_LENGTH:
        return None, "unread"
    text = _SPACE.sub(" ", statement).strip()
    effect = _EFFECT.match(text)
    if effect is None:
        return None, "unread"
    keyword, rest = effect.group(1).lower(), effect.group(2)
    if keyword in ("define", "deny"):
        return None, keyword
    grant = _GRANT.match(rest)
    scope = _scope(grant.group("location"), keyword, root) if grant else None
    if grant is None or scope is None:
        return None, "unread"
    subject_text = grant.group("subject").strip()
    foreign = False
    if keyword == ADMIT:
        subject_text, replaced = _OF_TENANCY.subn("", subject_text)
        foreign = bool(replaced)
    kind = subject_text.lower()
    subjects: Tuple[Subject, ...] = ()
    if kind not in EVERYONE:
        named = _SUBJECT.match(subject_text)
        listed = _subjects(named.group(2)) if named else None
        if named is None or listed is None:
            return None, "unread"
        kind = named.group(1).lower()
        subjects = listed
    return (
        Grant(
            effect=keyword,
            kind=kind,
            subjects=subjects,
            verb=(grant.group("verb") or "").lower(),
            resource=(grant.group("resource") or "").lower(),
            scope=scope,
            text=shown(statement),
            policy=policy,
            foreign=foreign,
            conditional=bool(grant.group("where")),
            tag_condition=bool(_TAG_CONDITION.search(grant.group("where") or "")),
        ),
        "grant",
    )


def parse_statements(statements: Sequence[str], policy: str = "", root: Root = NO_ROOT) -> Parsed:
    """Every statement of one policy, read."""
    grants: List[Grant] = []
    denies = unread = 0
    for statement in statements:
        grant, outcome = _parse(statement, policy, root)
        if grant is not None:
            grants.append(grant)
        elif outcome == "deny":
            denies += 1
        elif outcome == "unread":
            unread += 1
    return Parsed(tuple(grants), denies, unread)


def membership_control(grants: Sequence[Grant]) -> List[Grant]:
    """The statements that together let their holder put any user in any group:
    one that changes users and one that changes groups, both over the tenancy.
    Neither is high alone; held together they reach every group's rights."""
    held: Dict[str, List[Grant]] = {"users": [], "groups": []}
    for grant in grants:
        if (
            grant.effect != ENDORSE
            and grant.scope == TENANCY
            and grant.verb in _CHANGING_VERBS
            and grant.resource in held
        ):
            held[grant.resource].append(grant)
    if held["users"] and held["groups"]:
        return [*held["users"], *held["groups"]]
    return []


# --- Matching rules ----------------------------------------------------------

_TOKEN = re.compile(r"\s*(?:(?P<brace>[{},])|(?P<op>!=|=)|'(?P<value>[^']*)'|(?P<word>[\w.\-:]+))")
_INSTANCE = "instance"
_INSTANCE_VARIABLES = frozenset({"instance.id", "instance.compartment.id"})
_RESOURCE_VARIABLES = frozenset({"resource.id", "resource.compartment.id", "resource.type"})

Clause = Mapping[str, str]


def ocid_type(ocid: str) -> str:
    """The resource type an OCID names: its second part (``ocid1.<type>.``)."""
    parts = ocid.lower().split(".")
    return parts[1] if len(parts) > 2 and parts[0] == "ocid1" else ""


class _Rule:
    """A matching rule's tokens, read as Oracle documents the syntax: one
    condition (``variable = 'value'``) or ``any|all {condition, ...}``."""

    def __init__(self, text: str) -> None:
        self._tokens: List[Tuple[str, str]] = []
        position = 0
        while position < len(text):
            if text[position:].strip() == "":
                break
            match = _TOKEN.match(text, position)
            if match is None or len(self._tokens) > 8 * MAX_RULE_CONDITIONS:
                raise ValueError("not a matching rule")
            position = match.end()
            kind = match.lastgroup or ""
            self._tokens.append((kind, match.group(kind)))
        self._at = 0

    def _take(self, kind: str = "", text: str = "") -> str:
        if self._at >= len(self._tokens):
            raise ValueError("the rule ends early")
        found_kind, found = self._tokens[self._at]
        if (kind and found_kind != kind) or (text and found != text):
            raise ValueError("not a matching rule")
        self._at += 1
        return found

    def _peek(self) -> Tuple[str, str]:
        return self._tokens[self._at] if self._at < len(self._tokens) else ("", "")

    def _condition(self) -> Optional[Dict[str, str]]:
        """One condition as variable to value; None when it is one this module
        does not resolve (a tag, an inequality, a variable it does not know)."""
        variable = self._take("word").lower()
        if self._peek()[0] != "op":
            # A tag named without a value: every value of it matches.
            return None
        operator = self._take("op")
        value = self._take("value").strip().lower()
        known = variable in _INSTANCE_VARIABLES or variable in _RESOURCE_VARIABLES
        return {variable: value} if known and operator == "=" and value else None

    def _all(self) -> Optional[Dict[str, str]]:
        """The conditions of an ``all`` group as one clause; None when one of them
        is not resolved, is a group itself, or contradicts another."""
        self._take("brace", "{")
        clause: Dict[str, str] = {}
        resolved = True
        while True:
            if self._peek()[0] == "word" and self._peek()[1].lower() in ("any", "all"):
                self._skip_group()
                resolved = False
            else:
                condition = self._condition()
                if condition is None:
                    resolved = False
                else:
                    for variable, value in condition.items():
                        # Two values for one variable is not a rule to resolve.
                        resolved = resolved and clause.setdefault(variable, value) == value
            if self._separator() == "}":
                return clause if resolved else None

    def _separator(self) -> str:
        """The comma between two conditions or the brace that ends their group;
        an opening brace there is not a rule."""
        found = self._take("brace")
        if found == "{":
            raise ValueError("a group opens where a condition ends")
        return found

    def _skip_group(self) -> None:
        """Passes over a nested group, through its closing brace."""
        self._take("word")
        self._take("brace", "{")
        depth = 1
        while depth:
            kind, text = self._peek()
            self._take()
            if kind == "brace" and text in ("{", "}"):
                depth += 1 if text == "{" else -1

    def clauses(self) -> Optional[List[Clause]]:
        """The rule as alternatives, each a set of conditions that must all hold;
        None when any part of it is not resolved."""
        kind, text = self._peek()
        found: List[Optional[Dict[str, str]]] = []
        if kind == "word" and text.lower() == "all":
            self._take()
            found.append(self._all())
        elif kind == "word" and text.lower() == "any":
            self._take()
            self._take("brace", "{")
            while True:
                kind, text = self._peek()
                if kind == "word" and text.lower() == "all":
                    self._take()
                    found.append(self._all())
                elif kind == "word" and text.lower() == "any":
                    self._skip_group()
                    found.append(None)
                else:
                    found.append(self._condition())
                if self._separator() == "}":
                    break
        else:
            found.append(self._condition())
        if self._at != len(self._tokens):
            raise ValueError("the rule goes on after its end")
        if len(found) > MAX_RULE_CONDITIONS:
            return None
        whole: List[Clause] = []
        for clause in found:
            if clause is None or not _resolvable(clause):
                return None
            whole.append(clause)
        return whole


def _resolvable(clause: Clause) -> bool:
    """Whether a clause names its resources without a guess: instances by OCID
    or compartment, or other resources by OCID or by type. A compartment alone
    would admit every resource in it that can be a principal, which no listing
    tells."""
    variables = set(clause)
    if variables <= _INSTANCE_VARIABLES:
        return True
    if not variables <= _RESOURCE_VARIABLES:
        return False
    if clause.get("resource.type") == _INSTANCE or ocid_type(clause.get("resource.id", "")) == (
        _INSTANCE
    ):
        # Oracle documents the instance variables for instances; whether the
        # resource ones admit an instance is not documented.
        return False
    return "resource.id" in clause or "resource.type" in clause


def _admits(clause: Clause, ocid: str, compartment: str) -> bool:
    kind = ocid_type(ocid)
    checks = {
        "instance.id": kind == _INSTANCE and clause.get("instance.id") == ocid,
        "instance.compartment.id": (
            kind == _INSTANCE and clause.get("instance.compartment.id") == compartment
        ),
        "resource.id": kind != _INSTANCE and clause.get("resource.id") == ocid,
        "resource.compartment.id": (
            kind != _INSTANCE and clause.get("resource.compartment.id") == compartment
        ),
        "resource.type": kind != _INSTANCE and clause.get("resource.type") == kind,
    }
    return all(checks[variable] for variable in clause)


def rule_clauses(rule: str) -> Optional[List[Clause]]:
    """``rule`` as alternatives this module resolves, or None when it does not:
    a rule that names a tag, an inequality or a nested group, or that is not the
    documented syntax."""
    if not rule.strip() or len(rule) > MAX_PARSED_LENGTH:
        return None
    try:
        return _Rule(rule).clauses()
    except ValueError:
        return None


def clause_types(clauses: Sequence[Clause]) -> List[str]:
    """The resource types the clauses name, as an OCID names a type: an instance
    for the instance variables, the type given, or the type of the OCID given."""
    found = set[str]()
    for clause in clauses:
        if set(clause) & _INSTANCE_VARIABLES:
            found.add(_INSTANCE)
        if "resource.type" in clause:
            found.add(clause["resource.type"])
        if "resource.id" in clause:
            found.add(ocid_type(clause["resource.id"]))
    return sorted(found)


def admitted(clauses: Sequence[Clause], resources: Mapping[str, str]) -> List[str]:
    """The OCIDs of ``resources`` (OCID to compartment OCID) the clauses admit, sorted."""
    return sorted(
        ocid
        for ocid, compartment in resources.items()
        if any(_admits(clause, ocid.lower(), compartment.lower()) for clause in clauses)
    )
