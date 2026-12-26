"""What the AWS IAM source says of a role, a user and the root user (ADR 0054).

Pure functions over the records IAM returned: no request is made here. Each
takes what was read and gives the fields an architect acts on: who answers for
the identity, how its credentials stand, what its policies allow, who may assume
a role and whether the identity is used. Only metadata is kept: of an access key
its slot in the credential report, its state and its dates, never its ID or its
secret; of a trust policy who is trusted and whether an external ID is asked
for, never the external ID.

What a policy allows is read from its ``Allow`` statements alone. A ``Deny``, a
condition, a permissions boundary and an organisation's service control policy
can each take some of it away, and none is weighed: the status says what the
identity's own policies grant, and the reason beside it says which one.
"""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from importlib import resources
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from ardoq_sync import identity_attributes as shared
from ardoq_sync.connectors.identity_values import (
    MAX_IDENTIFIER_LENGTH,
    MAX_TEXT_LENGTH,
    activity_fields,
    address_free_text,
    bounded,
    cut,
    cut_words,
    moment_of,
    records_of,
    text_of,
    texts_of,
)
from ardoq_sync.identity_attributes import (
    ACTIVE,
    BROAD_READ,
    CREDENTIAL_WARNING_DAYS,
    EXPIRED,
    EXPIRES_SOON,
    HIGH_PRIVILEGE,
    NO_CREDENTIALS,
    NO_OWNER,
    NO_PERMISSIONS,
    NOT_REPORTED,
    OWNED,
    STANDARD,
    UNUSED_AFTER_DAYS,
    VALID,
)
from ardoq_sync.utils.dog_tag import DogTag, normalize_tags
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.text import bounded as bounded_text

# An access key older than this is due for rotation (CIS AWS Foundations
# Benchmark, "access keys are rotated every 90 days or less").
ROTATE_AFTER_DAYS = 90

# A role's credentials are temporary and issued by AWS for each session.
PLATFORM_MANAGED = "Managed by AWS"
ROTATION_OVERDUE = "Rotation overdue"

# What an identity is, in the one list every identity source shares.
KIND_ROLE = shared.KIND_AWS_ROLE
# A service-linked role: under AWS's own path and assumed by a service alone.
KIND_AWS_MANAGED = shared.KIND_AWS_MANAGED_ROLE
# The role IAM Identity Center makes for a permission set: people sign in to
# the account through it, with the permissions the estate gave the set.
KIND_SSO = shared.KIND_AWS_SSO_ROLE
KIND_USER = shared.KIND_AWS_USER
KIND_ROOT = shared.KIND_AWS_ROOT

# Who may assume a role, the most exposed first: the field holds the first that
# applies, and the text beside it names every principal.
TRUST_ANYONE = "Any AWS principal"
# A web identity provider trusted with no condition on who signs in through
# it: whoever the provider gives a token may assume the role.
TRUST_FEDERATED_OPEN = "Federated, any identity of the provider"
TRUST_ANYONE_CONDITIONAL = "Any AWS principal, under a condition"
TRUST_EXTERNAL_NO_ID = "Another account without external ID"
TRUST_EXTERNAL = "Another account"
TRUST_FEDERATED = "Federated"
TRUST_ACCOUNT = "This account"
TRUST_SERVICE = "AWS service"
TRUST_NONE = "No principal"
_TRUST_ORDER = (
    TRUST_ANYONE,
    TRUST_FEDERATED_OPEN,
    TRUST_ANYONE_CONDITIONAL,
    # A principal that could not be read may be anyone short of everyone.
    NOT_REPORTED,
    TRUST_EXTERNAL_NO_ID,
    TRUST_EXTERNAL,
    TRUST_FEDERATED,
    TRUST_ACCOUNT,
    TRUST_SERVICE,
)

CONSOLE_MFA = "Console with MFA"
CONSOLE_NO_MFA = "Console without MFA"
CONSOLE_NONE = "No console access"

# The name the credential report gives the root user's row.
ROOT_ROW = "<root_account>"
# The path of a service-linked role, which only AWS creates. Such a role is
# AWS's to manage, not the account's, so nobody in the account is its owner.
_SERVICE_LINKED_PATH = "/aws-service-role/"
# The path of the roles IAM Identity Center makes for its permission sets.
_SSO_PATH = "/aws-reserved/sso.amazonaws.com/"
# The tags that name a resource's owner (the tagging strategy's fallback tag).
_OWNER_TAGS = frozenset({"owner", "owner_email"})
# The service principals a workload assumes its role through, and the workload.
WORKLOAD_SERVICES: Mapping[str, str] = {
    "ec2.amazonaws.com": "EC2 instances",
    "lambda.amazonaws.com": "Lambda functions",
    "ecs-tasks.amazonaws.com": "ECS tasks",
    "eks.amazonaws.com": "EKS clusters",
    "pods.eks.amazonaws.com": "EKS pods",
}
# An OpenID Connect provider of an EKS cluster, which its service accounts
# assume roles through.
_EKS_OIDC = re.compile(r"oidc-provider/oidc\.eks\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?/id/")

# The property of an inventory resource that names the identity it runs as, by
# the resource's type as the AWS source writes it: a function's execution role
# and a cluster's role by ARN, an instance by its instance profile.
RUNS_AS_PROPERTIES: Mapping[str, str] = {
    "AWS-Lambda-Function": "Role",
    "AWS-EKS-Cluster": "RoleArn",
    "AWS-EC2-Instance": "IamInstanceProfile",
}

_ACCOUNT_ID = re.compile(r"^[0-9]{12}$")
_ARN = re.compile(r"^arn:[a-z0-9*-]+:([a-z0-9*-]*):[a-z0-9*-]*:([0-9]{12}|aws|\*|):(.+)$")
# The resource part of an ARN that names every resource, or every resource of
# one kind: ``*``, ``role/*``, ``*/*``. A bucket's ARN begins with the bucket's
# name, not a kind, so ``arn:aws:s3:::name/*`` is the objects of one bucket.
_EVERY_OF_A_KIND = re.compile(r"^(?:[A-Za-z-]+[/:])?[*?]+(?:[/:][*?]+)*$")
_EVERYTHING = re.compile(r"^[*?]+(?:[/:][*?]+)*$")
_NO_KIND_SERVICES = frozenset({"s3"})
# How far a statement's resources reach: one named resource; resources named by
# a wildcard; or every resource, or every one of a kind.
_NARROW, _WILD, _EVERY = 0, 1, 2
_WHERE = {_WILD: "resources named by a wildcard", _EVERY: "every resource"}
# What an action's name begins with when it only reads.
_READ_VERBS = (
    "get",
    "list",
    "describe",
    "batchget",
    "head",
    "lookup",
    "search",
    "view",
    "query",
    "scan",
    "select",
    "read",
    "check",
    "simulate",
)
# The one file that names the actions with which an identity can give itself,
# or another, more than it holds, or read what is secret: a policy attached or
# written, a boundary or a deny taken away, a new key or password, a role's
# trust rewritten, a role passed to a service, code run as a role, a secret's
# value read. Each name is as AWS's Service Authorization Reference spells it.
SENSITIVE_ACTIONS_FILE = "aws_iam_sensitive_actions.json"
# The key of an entry that says the action, allowed on the user who holds the
# policy, is no way to more access.
OWN_USER_KEY = "own_user"
_ACTION_NAME = re.compile(r"^[a-z0-9-]{1,64}:[A-Za-z0-9]{1,128}$")


def _entries(text: str) -> List[Dict[str, Any]]:
    """The entries of the sensitive actions file. ``ValueError`` names an entry
    that is not an action and a reason."""
    document: object = json.loads(text)
    entries: object = document.get("actions") if is_json_object(document) else None
    if not is_json_array(entries) or not entries:
        raise ValueError("The sensitive actions file holds no list of actions.")
    held: List[Dict[str, Any]] = []
    for entry in entries:
        action: object = entry.get("action") if is_json_object(entry) else None
        why: object = entry.get("why") if is_json_object(entry) else None
        if not is_json_object(entry) or not isinstance(action, str):
            raise ValueError(
                f"The sensitive actions file holds an entry that names no action: {action!r}"
            )
        if not _ACTION_NAME.fullmatch(action):
            raise ValueError(
                f"The sensitive actions file holds an entry that names no action: {action!r}"
            )
        if not isinstance(why, str) or not why.strip():
            raise ValueError(f"The sensitive actions file gives no reason for {action}.")
        if not isinstance(entry.get(OWN_USER_KEY, False), bool):
            raise ValueError(
                f"The sensitive actions file does not say true or false of {action} "
                f"under {OWN_USER_KEY}."
            )
        held.append(dict(entry))
    return held


def read_sensitive_actions(text: str) -> Dict[str, str]:
    """The sensitive actions of ``text``, lower-cased, each with why it matters.
    ``ValueError`` names an entry that is not an action and a reason."""
    return {str(entry["action"]).lower(): str(entry["why"]).strip() for entry in _entries(text)}


def read_own_user_actions(text: str) -> FrozenSet[str]:
    """The sensitive actions of ``text`` that are no way to more access when
    the user they are allowed on is the one who holds the policy: a user's own
    key, password and second factor."""
    return frozenset(
        str(entry["action"]).lower() for entry in _entries(text) if entry.get(OWN_USER_KEY)
    )


def _packaged_text() -> str:
    held = resources.files(__package__ or "ardoq_sync.connectors").joinpath(SENSITIVE_ACTIONS_FILE)
    return held.read_text(encoding="utf-8")


@lru_cache(maxsize=1)
def sensitive_actions() -> Mapping[str, str]:
    """The packaged sensitive actions, read at the first question and once: a
    module that only imports this one never opens the file. ``ValueError`` or
    ``OSError`` when the file cannot be used, which is not remembered."""
    return read_sensitive_actions(_packaged_text())


@lru_cache(maxsize=1)
def own_user_actions() -> FrozenSet[str]:
    """The packaged sensitive actions a user may be allowed on itself."""
    return read_own_user_actions(_packaged_text())


_HIGH, _BROAD, _STANDARD = 2, 1, 0


def arn_of(value: object) -> str:
    """``value`` as an ARN, bounded before anything reads it; anything that is not
    a text is empty."""
    return bounded_text(value, MAX_IDENTIFIER_LENGTH)


def _strings(value: object) -> List[str]:
    """A policy element that is one text or a list of them, as a list of texts
    each bounded before anything reads it."""
    held = [value] if isinstance(value, str) else texts_of(value)
    return [item[:MAX_IDENTIFIER_LENGTH] for item in held]


def _statements(document: Mapping[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """A policy's statements; the element is one object or a list of them. None
    when it is neither, or the list holds what is no statement: the document
    was read and not understood, which is not a document that says nothing."""
    held: object = document.get("Statement")
    if is_json_object(held):
        return [dict(held)]
    if not is_json_array(held) or not all(is_json_object(item) for item in held):
        return None
    return records_of(held)


def account_of(arn: str) -> str:
    """The account an ARN names; empty when it names none."""
    match = _ARN.fullmatch(arn)
    return match.group(2) if match and _ACCOUNT_ID.fullmatch(match.group(2)) else ""


def resource_of(arn: str) -> str:
    """The part of an ARN after the account: ``role/name``, ``user/name``, ``root``."""
    match = _ARN.fullmatch(arn)
    return match.group(3) if match else ""


def partition_of(arn: str) -> str:
    """The partition an ARN names (``aws``, ``aws-us-gov``, ``aws-cn``)."""
    parts = arn.split(":", 2)
    return parts[1] if len(parts) == 3 and parts[0] == "arn" and parts[1] else "aws"


# --- Ownership -------------------------------------------------------------


def role_kind(path: object, trust: str) -> str:
    """What kind of role a path and a trust policy make. Only AWS creates a role
    under the service-linked path, and such a role is assumed by a service and
    nobody else: a role there that anyone else may assume is read as the
    account's own. A role IAM Identity Center made for a permission set is a
    kind of its own: people administer the account through it, so it has an
    owner and a privilege like any role of the account. Any other path, AWS's
    reserved one included, is a role of the account."""
    if not isinstance(path, str):
        return KIND_ROLE
    if path.startswith(_SERVICE_LINKED_PATH) and trust == TRUST_SERVICE:
        return KIND_AWS_MANAGED
    return KIND_SSO if path.startswith(_SSO_PATH) else KIND_ROLE


def ownership(tags: object, tag: DogTag) -> str:
    """Whether a role or a user names who answers for it: a dog-tag that names an
    application or a technology product, or an owner tag. The owner tag's value,
    an address, is not kept. Tags that did not come with the record are tags
    that were not read: nobody is said to be missing."""
    if tag.apm or tag.trmp:
        return OWNED
    if not is_json_array(tags) and not is_json_object(tags):
        return NOT_REPORTED
    named = {key.strip().lower(): value for key, value in normalize_tags(tags).items()}
    return OWNED if any(named.get(key, "").strip() for key in _OWNER_TAGS) else NO_OWNER


# --- What the policies allow -------------------------------------------------


PrincipalLabel = Callable[[str], str]
UserLabel = PrincipalLabel


def part_of(arn: str) -> str:
    """What follows the account in a text shaped as an ARN, whatever its
    segments hold; the text itself when it is not so shaped."""
    return arn.split(":", 5)[-1]


@dataclass(frozen=True)
class Holder:
    """The identity a policy is weighed for. ``arn`` is its own ARN, and
    ``user_name`` and ``user_id`` are set for a user alone: a policy may name
    the user who holds it by a policy variable. ``shown`` says how a reason
    names a resource of IAM, by its ARN: by default the part that names it;
    the tree gives one that names no person where names are hidden."""

    arn: str = ""
    user_name: str = ""
    user_id: str = ""
    shown: PrincipalLabel = part_of


# The holder where none is named: no user, and resources shown as they are.
NOBODY = Holder()


@dataclass(frozen=True)
class Policy:
    """One policy an identity holds: how it holds it, its name and its document.
    ``document`` is None when the policy's text was not returned."""

    kind: str
    name: str
    document: Optional[Mapping[str, Any]]

    @property
    def text(self) -> str:
        return cut_words(f"{self.kind} {self.name}".strip())


@dataclass(frozen=True)
class _Pattern:
    """A ``Resource`` shaped as an ARN, a segment at a time. IAM matches each
    segment by itself, and a wildcard may stand in any of them."""

    partition: str
    service: str
    region: str
    account: str
    part: str

    def names_identity_service(self) -> bool:
        """Whether the service segment can match IAM or STS: ``iam``, ``*``,
        ``ia*`` and ``?am`` all can."""
        service = self.service.lower()
        return any(glob_matches(service, name) for name in ("iam", "sts"))

    @property
    def as_iam(self) -> str:
        """The ARN of the IAM resource this names, whatever stood for the
        service and the region."""
        return f"arn:{self.partition}:iam::{self.account}:{self.part}"

    @property
    def one_account(self) -> bool:
        """Whether one account of one partition is named, with no wildcard."""
        return bool(_ACCOUNT_ID.fullmatch(self.account)) and not _wild(self.partition)


def _wild(text: str) -> bool:
    return "*" in text or "?" in text


def _pattern_of(resource: str) -> Optional[_Pattern]:
    """``resource`` as the segments of an ARN; None when it is not so shaped."""
    pieces = resource.split(":", 5)
    if len(pieces) != 6 or pieces[0] != "arn" or not pieces[1] or not pieces[5]:
        return None
    return _Pattern(*pieces[1:])


def _reach_of(resource: str) -> int:
    """How far one ``Resource`` reaches. One with no wildcard in the part that
    names the resource is one resource, whatever stands in the segments before
    it: those are weighed where the resource is judged by name. A wildcard in
    the part is narrow no longer. It is every resource when the wildcard
    stands in the kind (``*``, ``r*``), or when wildcards alone follow the
    kind (``role/*``, ``role/?*``, ``*/*``); a bucket's ARN begins with the
    bucket's name, so there only wildcards alone are every resource (``*``,
    ``*/*``). A pattern that is no whole ARN (``*``, ``**``, ``a*``, ``arn:*``,
    ``arn:aws:*``) matches the ARNs of every service, so it is every resource."""
    if not _wild(resource):
        return _NARROW
    pattern = _pattern_of(resource)
    if pattern is None:
        return _EVERY
    part = pattern.part
    if not _wild(part):
        return _NARROW
    if pattern.service in _NO_KIND_SERVICES:
        return _EVERY if _EVERYTHING.fullmatch(part) else _WILD
    kind = re.split(r"[/:]", part, maxsplit=1)[0]
    if _wild(kind) or _EVERY_OF_A_KIND.fullmatch(part):
        return _EVERY
    return _WILD


def _element(statement: Mapping[str, Any], key: str) -> Optional[List[str]]:
    """A statement's element that is one text or a list of texts, each bounded
    before anything reads it. None when it is anything else, an empty list and
    a list that holds what is no text included: the element was read and not
    understood, which is not an element that names nothing."""
    value: object = statement.get(key)
    if isinstance(value, str):
        return [value[:MAX_IDENTIFIER_LENGTH]]
    if not is_json_array(value) or not value:
        return None
    if not all(isinstance(item, str) for item in value):
        return None
    return [str(item)[:MAX_IDENTIFIER_LENGTH] for item in value]


# The only version of the policy language that has policy variables: in a
# document of any other, ``${...}`` is plain text (IAM User Guide, "IAM policy
# elements: Variables and tags").
VARIABLES_VERSION = "2012-10-17"
# A variable of any length, a default value included, and one whose closing
# brace is missing: the element is at most 2,048 characters when it is read
# here, so the pattern's worst case, a run of openings and no close, is small.
_VARIABLE = re.compile(r"\$\{([^}]*)(?:\}|$)")


def _resolved(resource: str, holder: Holder, versioned: bool) -> str:
    """``resource`` with its policy variables given a value. ``${aws:username}``
    is the name, and ``${aws:userid}`` the unique ID, of the user who holds the
    policy, and of nobody else: for a role neither is the role's. Any other
    variable, either of them where the holder is no user, and any variable in a
    document that is not of the version that has them, is read as a wildcard:
    what it would stand for is not known here, and a wildcard is the most it
    can be, however long the variable is and whether or not it is closed.
    ``${$}`` is a dollar sign."""
    if "${" not in resource:
        return resource

    def value(match: "re.Match[str]") -> str:
        name = match.group(1).strip().lower()
        if name == "$":
            return "$"
        if versioned and name == "aws:username" and holder.user_name:
            return holder.user_name
        if versioned and name == "aws:userid" and holder.user_id:
            return holder.user_id
        return "*"

    return _VARIABLE.sub(value, resource)


def glob_matches(pattern: str, text: str) -> bool:
    """Whether ``text`` matches ``pattern`` as IAM matches an action: ``*`` is
    any run of characters and ``?`` any one. In time bounded by the product of
    the two lengths, whatever the pattern."""
    at_pattern = at_text = 0
    star = -1
    resume = 0
    while at_text < len(text):
        if at_pattern < len(pattern) and pattern[at_pattern] in ("?", text[at_text]):
            at_pattern += 1
            at_text += 1
        elif at_pattern < len(pattern) and pattern[at_pattern] == "*":
            star = at_pattern
            resume = at_text
            at_pattern += 1
        elif star >= 0:
            at_pattern = star + 1
            resume += 1
            at_text = resume
        else:
            return False
    return all(character == "*" for character in pattern[at_pattern:])


def _taken_in(pattern: str) -> List[str]:
    """The sensitive actions an action pattern takes in."""
    return [action for action in sensitive_actions() if glob_matches(pattern, action)]


def _judge(action: str, reach: int) -> Tuple[int, str]:
    """How much one allowed action is over resources named by a wildcard, and
    why. Every action, every action of a service and a sensitive action count
    wherever a wildcard names the resources; any other wildcard of actions
    counts over every resource alone."""
    action = cut(action).strip()
    lowered = action.lower()
    where = _WHERE[reach]
    service, colon, name = lowered.partition(":")
    if not lowered.replace(":", "", 1).strip("*") and "*" in lowered:
        return _HIGH, f"every action on {where}"
    if colon and not _wild(service) and name and not name.strip("*"):
        return _HIGH, f"every action of {service} on {where}"
    taken = _taken_in(lowered)
    if taken:
        return _HIGH, f"{action} on {where}, which {sensitive_actions()[taken[0]]}"
    if not colon:
        # No service is named: IAM takes no such action, and a wildcard here is
        # read on the safe side.
        if _wild(lowered):
            return _HIGH, f"{action} on {where}, a wildcard that is not a read"
        return _STANDARD, ""
    if name and not name.strip("*"):
        return _HIGH, f"every action of the services {service} names on {where}"
    if reach != _EVERY or not _wild(lowered):
        return _STANDARD, ""
    literal = re.split(r"[*?]", name, maxsplit=1)[0]
    if literal.startswith(_READ_VERBS):
        return _BROAD, ""
    return _HIGH, f"{action} on {where}, a wildcard that is not a read"


# The services whose sensitive actions give access by acting on one identity:
# on a named user, role, group or policy they count as they do on every one.
_IDENTITY_SERVICES = ("iam:", "sts:")
# The two that hand an identity the permissions of one role: on a named role
# they are worth what that role is.
_ROLE_BORROWING = frozenset({"iam:passrole", "sts:assumerole"})
_ROLE_RESOURCE = "role/"
_USER_RESOURCE = "user/"


@dataclass
class Assessment:
    """What an identity's own policies allow, before the roles it may borrow
    are weighed: the most they allow, why that is high, whether a policy's text
    was not read or not understood, whether anything is allowed, and each role
    it may assume or pass by name: the role's ARN, empty where a wildcard names
    its account, with the policy, the action and the role that say so."""

    level: int = _STANDARD
    reasons: List[str] = field(default_factory=list[str])
    unread: bool = False
    allows: bool = False
    borrows: List[Tuple[str, str]] = field(default_factory=list[Tuple[str, str]])

    def high(self, policy: "Policy", reason: str) -> None:
        self.level = _HIGH
        self.reasons.append(cut_words(f"{policy.text}: {reason}"))


def _named(pattern: _Pattern, holder: Holder) -> str:
    """A named resource of IAM as a reason shows it: as the holder's tree names
    the part of its ARN that names it."""
    return cut(holder.shown(pattern.as_iam))


def _own_user(pattern: _Pattern, holder: Holder) -> bool:
    """Whether a named resource is the user who holds the policy."""
    own = _pattern_of(holder.arn)
    return (
        own is not None
        and own.part.startswith(_USER_RESOURCE)
        and pattern.part == own.part
        and glob_matches(pattern.account, own.account)
        and glob_matches(pattern.partition, own.partition)
    )


def _judge_named(
    policy: "Policy",
    actions: Optional[Sequence[str]],
    pattern: _Pattern,
    held: Assessment,
    holder: Holder,
) -> None:
    """What a statement allows on one named resource, when the resource can be
    one of IAM. A sensitive action of IAM or STS gives access whichever
    identity it is allowed on: a policy attached to one user, a new version of
    one policy, one role's trust rewritten. Not so a user's own key, password
    and second factor, allowed on the user who holds the policy: they give the
    user nothing it has not. Assuming or passing one named role is worth what
    that role is, which is weighed once every role was read. ``actions`` is
    None for a statement that allows every action but those it names."""
    if not pattern.names_identity_service():
        return
    shown = _named(pattern, holder)
    if actions is None:
        held.high(policy, f"every action but those it names, on {shown}")
        return
    spared = own_user_actions() if _own_user(pattern, holder) else frozenset[str]()
    for action in actions:
        action = cut(action).strip()
        taken = [name for name in _taken_in(action.lower()) if name.startswith(_IDENTITY_SERVICES)]
        direct = [name for name in taken if name not in _ROLE_BORROWING and name not in spared]
        if direct:
            held.high(policy, f"{action} on {shown}, which {sensitive_actions()[direct[0]]}")
        elif not any(name in _ROLE_BORROWING for name in taken):
            continue
        elif pattern.part.startswith(_ROLE_RESOURCE):
            # A role of an account or a partition a wildcard names is no one
            # role of the tree: it is given no ARN, and so is read as unread.
            target = pattern.as_iam if pattern.one_account else ""
            # Cut once, with what the role is worth, where it becomes a reason.
            held.borrows.append((target, f"{policy.text}: {action} on {shown}"))
        else:
            held.high(policy, f"{action} on {shown}, which names no role")


def _weigh_statement(
    policy: Policy, statement: Mapping[str, Any], versioned: bool, held: Assessment, holder: Holder
) -> None:
    """Adds what one statement allows to ``held``. An effect that is neither
    ``Allow`` nor ``Deny``, and a ``Resource`` or an ``Action`` that is neither
    a text nor a list of texts, were read and not understood."""
    effect: object = statement.get("Effect")
    if effect == "Deny":
        return
    if effect != "Allow":
        held.unread = True
        return
    named: List[str] = []
    # A statement that names every resource but some, or names none, is read
    # as every resource.
    every = "NotResource" in statement or "Resource" not in statement
    if not every:
        read = _element(statement, "Resource")
        if read is None:
            held.unread = True
            return
        named = [_resolved(resource, holder, versioned) for resource in read]
    actions: Optional[List[str]] = None
    if "NotAction" not in statement:
        actions = _element(statement, "Action")
        if actions is None:
            held.unread = True
            return
    held.allows = True
    reach = _EVERY if every else _NARROW
    for resource in named:
        reach_here = _reach_of(resource)
        reach = max(reach, reach_here)
        if reach_here != _NARROW:
            continue
        pattern = _pattern_of(resource)
        if pattern is None:
            # Neither ``*`` nor an ARN: what it names is not known.
            held.unread = True
        else:
            _judge_named(policy, actions, pattern, held, holder)
    if reach == _NARROW:
        return
    if actions is None:
        held.high(policy, f"every action but those it names, on {_WHERE[reach]}")
        return
    for action in actions:
        weight, reason = _judge(action, reach)
        held.level = max(held.level, weight)
        if reason:
            held.reasons.append(cut_words(f"{policy.text}: {reason}"))


def _weigh(policy: Policy, held: Assessment, holder: Holder) -> None:
    """Adds what one policy allows to ``held``. A document whose statements
    cannot be read is a policy that was not understood, not one that allows
    nothing."""
    document = policy.document or {}
    statements = _statements(document)
    if statements is None:
        held.unread = True
        return
    versioned = document.get("Version") == VARIABLES_VERSION
    for statement in statements:
        _weigh_statement(policy, statement, versioned, held, holder)


def assess(policies: Sequence[Policy], holder: Holder = NOBODY) -> Assessment:
    """What ``policies`` allow by themselves the identity that holds them."""
    held = Assessment()
    for policy in policies:
        if policy.document is None:
            held.unread = True
        else:
            _weigh(policy, held, holder)
    return held


Worth = Tuple[int, bool]
# A role that was not read, in this account or another, is worth the most:
# nothing says it is less.
_UNREAD_ROLE: Worth = (_HIGH, False)


class RoleWorths:
    """What each role of a tree is worth to who may assume or pass it: the most
    it and every role reached from it allow, and whether any of them was not
    wholly read.

    Every role's worth is worked out once for the tree, at the first question,
    in one pass over the roles and what they borrow: roles that borrow each
    other in a ring are worth the same and are settled together, after every
    role the ring reaches. No call calls itself, so a long chain of roles is
    no deeper than a short one. ``evaluations`` counts the roles settled.
    """

    def __init__(self, roles: Mapping[str, Assessment]) -> None:
        self._roles = roles
        self._worths: Optional[Dict[str, Worth]] = None
        self.evaluations = 0

    def knows(self, arn: str) -> bool:
        return arn in self._roles

    def worth(self, arn: str) -> Worth:
        """What the role named ``arn`` is worth; the most for one not read."""
        if self._worths is None:
            self._worths = self._settled()
        return self._worths.get(arn, _UNREAD_ROLE)

    def _borrowed(self, arn: str) -> List[str]:
        return [target for target, _ in self._roles[arn].borrows]

    def _settled(self) -> Dict[str, Worth]:
        """Every role's worth. The roles are walked depth first with a stack of
        the walk's own; a role that reaches back to no earlier role closes the
        ring it heads, and by then every role the ring reaches is settled."""
        worths: Dict[str, Worth] = {}
        order: Dict[str, int] = {}
        lowest: Dict[str, int] = {}
        open_roles: List[str] = []
        is_open: Set[str] = set()
        for start in self._roles:
            if start in order:
                continue
            order[start] = lowest[start] = len(order)
            open_roles.append(start)
            is_open.add(start)
            walk = [(start, iter(self._borrowed(start)))]
            while walk:
                role, targets = walk[-1]
                deeper = False
                for target in targets:
                    if target not in self._roles:
                        continue
                    if target not in order:
                        order[target] = lowest[target] = len(order)
                        open_roles.append(target)
                        is_open.add(target)
                        walk.append((target, iter(self._borrowed(target))))
                        deeper = True
                        break
                    if target in is_open:
                        lowest[role] = min(lowest[role], order[target])
                if deeper:
                    continue
                walk.pop()
                if walk:
                    lowest[walk[-1][0]] = min(lowest[walk[-1][0]], lowest[role])
                if lowest[role] != order[role]:
                    continue
                ring: List[str] = []
                while not ring or ring[-1] != role:
                    ring.append(open_roles.pop())
                    is_open.discard(ring[-1])
                self._settle(ring, worths)
        return worths

    def _settle(self, ring: Sequence[str], worths: Dict[str, Worth]) -> None:
        """Gives every role of ``ring`` the most that it, the ring's other
        roles and every settled role they borrow are worth."""
        level, unread = _STANDARD, False
        members = set(ring)
        for role in ring:
            held = self._roles[role]
            level = max(level, held.level)
            unread = unread or held.unread
            for target in self._borrowed(role):
                if target in members:
                    continue
                reached = worths.get(target, _UNREAD_ROLE)
                level = max(level, reached[0])
                unread = unread or reached[1]
        for role in ring:
            worths[role] = (level, unread)
        self.evaluations += len(ring)


Roles = Union[RoleWorths, Mapping[str, Assessment]]


def privilege_fields(
    policies: Sequence[Policy],
    boundary: str = "",
    roles: Optional[Roles] = None,
    holder: Holder = NOBODY,
) -> Dict[str, Any]:
    """The policies an identity holds and one privilege status with its reasons.

    ``High privilege`` when a policy allows, on resources a wildcard names:
    every action; every action but those it names; every action of a service;
    or a sensitive action of the packaged list. Also when it allows, on every
    resource or every one of a kind, a wildcard of actions that is not a read;
    or, on one named identity or policy of IAM, a sensitive action of IAM,
    unless it is the holder's own key, password or second factor. One that may
    assume or pass a named role is worth what that role is, by ``roles``, each
    role's worth by its ARN; a role not found there is high. ``Broad read``
    when nothing is high and a policy allows a wildcard of reads on every
    resource. A resource is narrow only when the part of its ARN that names it
    holds no wildcard. A policy whose text was not returned, or not understood,
    makes the status ``Not reported`` unless something read is high.
    """
    fields: Dict[str, Any] = {"identity_permission_count": len(policies)}
    if boundary:
        fields["aws_iam_permissions_boundary"] = boundary
    if not policies:
        fields["identity_privilege"] = NO_PERMISSIONS
        return fields
    fields["identity_permissions"] = bounded([policy.text for policy in policies])
    worths = roles if isinstance(roles, RoleWorths) else RoleWorths(roles or {})
    held = assess(policies, holder)
    level, unread, reasons = held.level, held.unread, list(held.reasons)
    for target, said in held.borrows:
        worth, partly = worths.worth(target)
        level = max(level, worth)
        unread = unread or partly
        if worth == _HIGH:
            what = "a high-privilege role" if worths.knows(target) else "a role that was not read"
            reasons.append(cut_words(f"{said}, {what}"))
    if level == _HIGH:
        fields["identity_privilege"] = HIGH_PRIVILEGE
        fields["identity_high_privilege"] = bounded(reasons)
    elif unread:
        fields["identity_privilege"] = NOT_REPORTED
    elif level == _BROAD:
        fields["identity_privilege"] = BROAD_READ
    else:
        fields["identity_privilege"] = STANDARD if held.allows else NO_PERMISSIONS
    return fields


def root_privilege_fields() -> Dict[str, Any]:
    """The root user holds every permission of its account; no policy says so."""
    return {
        "identity_privilege": HIGH_PRIVILEGE,
        "identity_high_privilege": ["The root user of the account: every action on every resource"],
    }


# --- Who may assume a role ---------------------------------------------------


# The condition operators that fail a request which lacks the key, or holds
# another value: the ``String`` comparisons that are no negation. ``IfExists``
# and ``ForAllValues`` pass a request without the key, and a negation and
# ``Null`` ask for no value, so none of them is a condition a caller must meet.
_REQUIRING_OPERATORS = frozenset({"stringequals", "stringequalsignorecase", "stringlike"})
_ANY_VALUE = "foranyvalue:"


def _requires(statement: Mapping[str, Any], wanted: Callable[[str], bool]) -> bool:
    """Whether a statement's condition holds a request to a value of a key
    ``wanted`` picks. The value is read only to see that it is more than
    wildcards (``*``, ``?*``), which any value meets; it is not kept."""
    condition: object = statement.get("Condition")
    if not is_json_object(condition):
        return False
    for operator, operands in condition.items():
        name = str(operator)[:MAX_TEXT_LENGTH].strip().lower().removeprefix(_ANY_VALUE)
        if name not in _REQUIRING_OPERATORS or not is_json_object(operands):
            continue
        for key, values in operands.items():
            if not wanted(str(key)[:MAX_TEXT_LENGTH].strip().lower()):
                continue
            held = _strings(values)
            if held and all(value.strip("*?") for value in held):
                return True
    return False


def _has_external_id(statement: Mapping[str, Any]) -> bool:
    """Whether a statement asks for an external ID. Its value is not kept."""
    return _requires(statement, lambda key: key == "sts:externalid")


# The web identity providers a trust policy names by domain, not by ARN.
_WEB_IDENTITY_DOMAINS = frozenset(
    {
        "cognito-identity.amazonaws.com",
        "accounts.google.com",
        "graph.facebook.com",
        "www.amazon.com",
    }
)
# The condition keys that say who, of everyone a provider signs in, may assume
# the role: the token's subject for an OpenID Connect provider; for the
# providers named by domain also the application or the identity pool.
_SUBJECT_KEYS: Tuple[str, ...] = (":sub",)
_DOMAIN_SUBJECT_KEYS: Tuple[str, ...] = (":sub", ":aud", ":app_id", ":id")


def _open_federation(value: str, statement: Mapping[str, Any]) -> bool:
    """Whether a federated principal is a web identity provider trusted with no
    condition on who signs in through it. A SAML provider is the estate's own
    directory and is not read so."""
    keys: Tuple[str, ...]
    if value.strip().lower() in _WEB_IDENTITY_DOMAINS:
        keys = _DOMAIN_SUBJECT_KEYS
    elif resource_of(value).startswith("oidc-provider/"):
        keys = _SUBJECT_KEYS
    else:
        return False
    return not _requires(statement, lambda key: key.endswith(keys))


_ASSUMED_ROLE = "assumed-role/"
# The unique ID of a role or of a user, which stands in a trust policy where
# the one it named was deleted. IAM begins a role's with ``AROA`` and a user's
# with ``AIDA`` (IAM User Guide, "IAM identifiers", unique ID prefixes); an ID
# of any other prefix names a key, a group, a policy or a certificate, none of
# which a trust policy can name, and is not passed for one.
_PRINCIPAL_ID = re.compile(r"^(?:AROA|AIDA)[A-Z0-9]{12,124}$")
# The resources of IAM whose names the estate chose for a workload or a
# provider, never for a person: they are shown as they are where names are
# hidden. An assumed role keeps its role and loses its session.
_NO_PERSON = (_ROLE_RESOURCE, "instance-profile/", "oidc-provider/", "saml-provider/")
# What stands for a resource that can name a person, by how its name begins.
_UNNAMED: Mapping[str, str] = {
    _USER_RESOURCE: "a user",
    "federated-user/": "a federated user",
    "mfa/": "an MFA device",
    "sms-mfa/": "an MFA device",
    "u2f/": "an MFA device",
    "group/": "a group",
    "policy/": "a policy",
}
UNNAMED_RESOURCE = "a resource of IAM"
UNREAD_PRINCIPAL = "a principal that could not be read"


def without_person(resource: str) -> str:
    """The resource part of an ARN of IAM without what can name a person. A
    role, an instance profile and a provider are as they were, and ``root``
    is. A session is cut from an assumed role, which keeps the role. A user,
    under whatever path, a federated user, an MFA device, a group and a policy
    are named by their kind alone, and so is anything else: only what is known
    to name no person is shown."""
    if resource == "root" or resource.startswith(_NO_PERSON):
        return resource
    if resource.startswith(_ASSUMED_ROLE):
        return "/".join(resource.split("/")[:2])
    for prefix, kind in _UNNAMED.items():
        if resource.startswith(prefix):
            return kind
    return UNNAMED_RESOURCE


def _aws_principal(
    value: str, account_id: str, external_id: bool, label: PrincipalLabel
) -> Tuple[str, str]:
    """How exposed one ``AWS`` principal is, and how it is named: as ``label``
    says of its ARN, by default as the ARN does. One that is neither an
    account, an ARN nor a unique ID could not be read, and is not passed for
    this account's."""
    account = value if _ACCOUNT_ID.fullmatch(value) else account_of(value)
    resource = "" if _ACCOUNT_ID.fullmatch(value) else resource_of(value)
    if not account:
        if _PRINCIPAL_ID.fullmatch(value):
            # A unique ID stands where the role or user it named was deleted.
            return TRUST_ACCOUNT, "a principal that no longer exists"
        return NOT_REPORTED, UNREAD_PRINCIPAL
    if resource not in ("", "root"):
        resource = label(value)
    if account == account_id:
        named = "this account" if resource in ("", "root") else f"this account's {resource}"
        return TRUST_ACCOUNT, named
    named = f"account {account}" if resource in ("", "root") else f"account {account} {resource}"
    if external_id:
        return TRUST_EXTERNAL, f"{named}, with an external ID"
    return TRUST_EXTERNAL_NO_ID, named


def _federated(value: str) -> str:
    """A federated provider by the name the account gave it, or its domain."""
    return f"federated {resource_of(value) or value}"


# What a trust policy's ``Principal`` may be keyed by.
_PRINCIPAL_KEYS = frozenset({"AWS", "Service", "Federated"})


@dataclass
class _Trusted:
    """Who a trust policy's statements trust, gathered a principal at a time."""

    account_id: str
    label: PrincipalLabel
    kinds: List[str] = field(default_factory=list[str])
    named: List[str] = field(default_factory=list[str])
    workloads: List[str] = field(default_factory=list[str])

    def take(self, kind: str, name: str) -> None:
        self.kinds.append(kind)
        self.named.append(name)

    def statement(self, statement: Mapping[str, Any]) -> None:
        """Adds whom one ``Allow`` statement trusts. A ``Principal`` that is
        neither ``*`` nor an object of ``AWS``, ``Service`` and ``Federated``,
        each one text or a list of texts, was read and not understood: a bare
        ARN, a list, an empty object, another key and a value that is no text
        are each a principal that could not be read, never no principal."""
        conditional = is_json_object(statement.get("Condition")) and bool(statement["Condition"])
        anyone = TRUST_ANYONE_CONDITIONAL if conditional else TRUST_ANYONE
        principal: object = statement.get("Principal")
        if "NotPrincipal" in statement or principal == "*":
            self.take(anyone, "any AWS principal")
            return
        if not is_json_object(principal) or not principal:
            self.take(NOT_REPORTED, UNREAD_PRINCIPAL)
            return
        for key in principal:
            values = _element(principal, key)
            if values is None or key not in _PRINCIPAL_KEYS:
                self.take(NOT_REPORTED, UNREAD_PRINCIPAL)
                continue
            for value in values:
                self._principal(str(key), value, statement, anyone)

    def _principal(self, key: str, value: str, statement: Mapping[str, Any], anyone: str) -> None:
        if key == "Service":
            self.take(TRUST_SERVICE, f"service {value}")
            workload = WORKLOAD_SERVICES.get(value.lower())
            if workload:
                self.workloads.append(workload)
        elif key == "Federated":
            if _open_federation(value, statement):
                self.take(
                    TRUST_FEDERATED_OPEN, f"{_federated(value)}, with no condition on who signs in"
                )
            else:
                self.take(TRUST_FEDERATED, _federated(value))
            if _EKS_OIDC.search(value):
                self.workloads.append("EKS service accounts")
        elif value == "*":
            self.take(anyone, "any AWS principal")
        else:
            self.take(
                *_aws_principal(value, self.account_id, _has_external_id(statement), self.label)
            )


def trust_fields(
    document: object, account_id: str, user_label: PrincipalLabel = resource_of
) -> Dict[str, Any]:
    """Who a role's trust policy lets assume it: the most exposed kind of
    principal, every principal named, and the workloads that run as the role.
    A document that is no object is a trust policy that was not returned."""
    statements = _statements(document) if is_json_object(document) else None
    if statements is None:
        return {"aws_iam_trust": NOT_REPORTED}
    trusted = _Trusted(account_id, user_label)
    for statement in statements:
        effect: object = statement.get("Effect")
        if effect == "Allow":
            trusted.statement(statement)
        elif effect != "Deny":
            # Neither effect IAM knows: whom the statement trusts is not known.
            trusted.take(NOT_REPORTED, UNREAD_PRINCIPAL)
    fields: Dict[str, Any] = {
        "aws_iam_trust": next((kind for kind in _TRUST_ORDER if kind in trusted.kinds), TRUST_NONE)
    }
    if trusted.named:
        fields["aws_iam_trusted"] = bounded([cut(name) for name in trusted.named])
    if trusted.workloads:
        fields["aws_iam_workloads"] = bounded(trusted.workloads)
    return fields


def trusted_arns(document: object) -> List[str]:
    """The ARNs of the roles and users a trust policy lets assume the role."""
    if not is_json_object(document):
        return []
    arns: List[str] = []
    for statement in _statements(document) or []:
        principal: object = statement.get("Principal")
        if statement.get("Effect") == "Allow" and is_json_object(principal):
            arns.extend(value for value in _strings(principal.get("AWS")) if resource_of(value))
    return arns


# --- Credentials -------------------------------------------------------------


def role_credential_fields() -> Dict[str, Any]:
    """A role has no credentials of its own to rotate or to lose."""
    return {"identity_credential_count": 0, "identity_credential_status": PLATFORM_MANAGED}


# What the credential report writes where it holds no date: a credential never
# used or never set, and a column it does not fill for the root user.
_NO_DATE = frozenset({"n/a", "no_information", "not_supported"})


def _flag(value: object) -> Optional[bool]:
    """A column of the credential report that is ``true`` or ``false``; None for
    anything else, which is a column the report did not answer."""
    text = value.strip().lower() if isinstance(value, str) else ""
    if text == "true":
        return True
    return False if text == "false" else None


def _report_moment(value: object) -> Tuple[Optional[datetime], bool]:
    """A date of the credential report, and whether the column was read: a
    column that says there is no date was; a missing or unreadable one was not."""
    if isinstance(value, str) and value.strip().lower() in _NO_DATE:
        return None, True
    moment = moment_of(value)
    return moment, moment is not None


def _day(moment: Optional[datetime], known: bool, none: str) -> str:
    if moment is not None:
        return moment.date().isoformat()
    return none if known else "not reported"


def _stale(moment: datetime, now: datetime, days: int) -> bool:
    return (now - moment).days > days


@dataclass
class _Credentials:
    """What one row of the credential report says, gathered a credential at a
    time. ``whole`` turns False at the first column that was not answered: from
    then on nothing here passes for the user's every credential."""

    now: datetime
    described: List[str]
    used: List[datetime]
    unused: int = 0
    overdue: bool = False
    whole: bool = True

    def idle(self, last: Optional[datetime], since: Optional[datetime]) -> None:
        """Counts a credential last used at ``last``, or never used and made at
        ``since``, when that is too long ago; neither date known is not whole."""
        reference = last or since
        if reference is None:
            self.whole = False
        elif _stale(reference, self.now, UNUSED_AFTER_DAYS):
            self.unused += 1

    def password(self, row: Mapping[str, Any]) -> Optional[bool]:
        enabled = _flag(row.get("password_enabled"))
        if enabled is None:
            self.whole = False
        if not enabled:
            return enabled
        last, known = _report_moment(row.get("password_last_used"))
        self.described.append(f"console password, last used {_day(last, known, 'never')}")
        if not known:
            self.whole = False
            return enabled
        if last is not None:
            self.used.append(last)
        changed, _ = _report_moment(row.get("password_last_changed"))
        created, _ = _report_moment(row.get("user_creation_time"))
        self.idle(last, changed or created)
        return enabled

    def access_key(self, slot: str, row: Mapping[str, Any]) -> None:
        active = _flag(row.get(f"access_key_{slot}_active"))
        if active is None:
            self.whole = False
        if not active:
            return
        made, _ = _report_moment(row.get(f"access_key_{slot}_last_rotated"))
        last, known = _report_moment(row.get(f"access_key_{slot}_last_used_date"))
        self.described.append(_key_text(slot, made, last, known, row))
        if made is None:
            # An active key was made on some day: without it its age is not known.
            self.whole = False
        else:
            self.overdue = self.overdue or _stale(made, self.now, ROTATE_AFTER_DAYS)
        if not known:
            self.whole = False
            return
        if last is not None:
            self.used.append(last)
        self.idle(last, made)

    def certificate(self, slot: str, row: Mapping[str, Any]) -> None:
        active = _flag(row.get(f"cert_{slot}_active"))
        if active is None:
            self.whole = False
        if active:
            made, _ = _report_moment(row.get(f"cert_{slot}_last_rotated"))
            self.described.append(
                f"signing certificate {slot}, created {_day(made, True, 'unknown')}"
            )
            if made is None:
                # An active certificate was made on some day: a row that does
                # not say which did not answer the column.
                self.whole = False


def credential_fields(row: Optional[Mapping[str, Any]], now: datetime) -> Dict[str, Any]:
    """How a user's password, access keys and signing certificates stand, from the
    user's row of the credential report; ``None`` is a report that was not read.

    A key is named by its slot in the report (1 or 2), never by its ID. The
    status is the most pressing of: ``Rotation overdue`` (an active key older
    than 90 days), ``Expired`` or ``Expires soon`` (a password the account's
    policy makes lapse), ``Valid``, or ``No credentials``.

    A row that does not answer every column is not the user's every credential.
    What it shows is still said: a key that is overdue, a use that is recent.
    Nothing it cannot show is: no count, no ``Valid``, no ``No credentials``,
    no ``No console access`` and no ``Unused`` comes from such a row; each is
    ``Not reported``.
    """
    if row is None:
        return {
            "identity_credential_status": NOT_REPORTED,
            "identity_activity": NOT_REPORTED,
            "aws_iam_console": NOT_REPORTED,
        }
    held = _Credentials(now, [], [])
    password = held.password(row)
    for slot in ("1", "2"):
        held.access_key(slot, row)
    for slot in ("1", "2"):
        held.certificate(slot, row)
    lapses, lapse_known = (
        _report_moment(row.get("password_next_rotation")) if password else (None, True)
    )
    whole = held.whole and lapse_known
    fields: Dict[str, Any] = {"aws_iam_console": _console(password, _flag(row.get("mfa_active")))}
    fields.update(activity_fields(max(held.used) if held.used else None, now))
    if not whole and fields["identity_activity"] != ACTIVE:
        fields["identity_activity"] = NOT_REPORTED
    if whole:
        fields["identity_credential_count"] = len(held.described)
        # Of a user's credentials only the console password lapses: a key and a
        # certificate are in force until someone switches them off.
        fields["identity_expired_credentials"] = int(lapses is not None and lapses <= now)
        fields["aws_iam_unused_credentials"] = held.unused
    if held.described:
        fields["identity_credentials"] = bounded(
            held.described if whole else [*held.described, "not every credential was reported"]
        )
    if lapses is not None:
        fields["identity_credential_expires"] = lapses.date().isoformat()
    fields["identity_credential_status"] = _status(held, whole, lapses, now)
    return fields


def _status(held: _Credentials, whole: bool, lapses: Optional[datetime], now: datetime) -> str:
    """The most pressing thing a row shows; what a row that is not whole cannot
    show is ``Not reported``."""
    if held.overdue:
        return ROTATION_OVERDUE
    if lapses is not None and lapses <= now:
        return EXPIRED
    if lapses is not None and (lapses - now).days <= CREDENTIAL_WARNING_DAYS:
        return EXPIRES_SOON
    if not whole:
        return NOT_REPORTED
    return VALID if held.described else NO_CREDENTIALS


def _console(password: Optional[bool], mfa: Optional[bool]) -> str:
    """Whether a user signs in to the console, and with a second factor. A column
    the report did not answer is ``Not reported``, never no access or no MFA."""
    if password is False:
        return CONSOLE_NONE
    if password is None or mfa is None:
        return NOT_REPORTED
    return CONSOLE_MFA if mfa else CONSOLE_NO_MFA


def _key_text(
    slot: str, made: Optional[datetime], last: Optional[datetime], known: bool, row: Any
) -> str:
    """One active access key, by its slot and its dates."""
    text = f"access key {slot}, created {_day(made, True, 'unknown')}"
    if last is None:
        return f"{text}, never used" if known else f"{text}, last use not reported"
    text = f"{text}, last used {_day(last, True, '')}"
    service = text_of(row.get(f"access_key_{slot}_last_used_service"))
    region = text_of(row.get(f"access_key_{slot}_last_used_region"))
    where = [part for part in (service, region) if part and part != "N/A"]
    return cut_words(f"{text} ({', '.join(where)})") if where else text


def role_activity_fields(role: Mapping[str, Any], now: datetime) -> Dict[str, Any]:
    """When a role was last assumed. IAM reports the trailing 400 days: a role
    whose record of use is there and holds no date was not used in them. A record
    of use that is missing, or a date that cannot be read, is ``Not reported``."""
    last_used: object = role.get("RoleLastUsed")
    if not is_json_object(last_used):
        return {"identity_activity": NOT_REPORTED}
    if "LastUsedDate" not in last_used:
        return activity_fields(None, now)
    moment = moment_of(last_used["LastUsedDate"])
    if moment is None:
        return {"identity_activity": NOT_REPORTED}
    return activity_fields(moment, now)


# --- The identity a resource runs as -----------------------------------------


def runs_as(resource_type: str, properties: Mapping[str, Any]) -> str:
    """The role, or the instance profile, a resource of the AWS inventory runs
    as; empty when its type names none or the resource holds none. A role is its
    ARN; an instance profile named without one is ``instance-profile/<name>``.
    An identifier as long as the longest that is kept may be the beginning of a
    longer one: which identity it names is ``Not reported``."""
    raw: object = properties.get(RUNS_AS_PROPERTIES.get(resource_type, ""))
    if isinstance(raw, str) and len(raw.strip()) >= MAX_IDENTIFIER_LENGTH:
        return NOT_REPORTED
    held = address_free_text(arn_of(raw), MAX_IDENTIFIER_LENGTH)
    if not held or held.startswith("arn:"):
        return held
    return f"instance-profile/{held}"
