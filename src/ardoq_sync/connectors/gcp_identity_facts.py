"""What the Google Cloud identity source says of a service account (ADR 0055).

Pure functions over what Cloud Asset Inventory returned: no request is made here.
A fact every identity source gives is written under the field they share, with
the values they share (``ardoq_sync.identity_attributes``, ADR 0054), so one
report reads every cloud; what Google Cloud alone says is a field of its own.

A role is classed by its ID, which Google assigns and never changes, and by what
its definition allows, which Cloud Asset reports for the roles a policy uses.
Never by its title. What could not be read, or was read only in part, is never
reported as none: the account then says ``Not reported``, a count that would
pass for the whole is left out and a list says that more may exist.

Text from outside is cut to a bound before any pattern is tried on it and loses
its control characters before it reaches a node. A person is named by what
stands before the ``@`` of their address and never by the address; an estate
that hides names counts people, groups, domains and federated identities by
kind and names none of them, and no digest of an address is ever written. An
address in any free text is withheld; a service account's address is the
identifier of a resource and is kept.
"""

import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple, cast

from ardoq_sync import identity_attributes as identity
from ardoq_sync.connectors import identity_values as values
from ardoq_sync.connectors.gcp_role_rules import rules
from ardoq_sync.utils.dog_tag import ADDRESS_PLACEHOLDER
from ardoq_sync.utils.identity_names import local_part
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.text import without_userinfo, words_within

PROJECT_ASSET = "cloudresourcemanager.googleapis.com/Project"
FOLDER_ASSET = "cloudresourcemanager.googleapis.com/Folder"
ORGANISATION_ASSET = "cloudresourcemanager.googleapis.com/Organization"
ACCOUNT_ASSET = "iam.googleapis.com/ServiceAccount"
KEY_ASSET = "iam.googleapis.com/ServiceAccountKey"
# A binding on one of these reaches everything beneath it; a binding on a single
# resource does not, and never makes an identity privileged.
SCOPE_ASSETS: Mapping[str, str] = {
    PROJECT_ASSET: "project",
    FOLDER_ASSET: "folder",
    ORGANISATION_ASSET: "organisation",
}

USER_MANAGED = identity.KIND_GCP_USER_MANAGED
DEFAULT_ACCOUNT_KIND = identity.KIND_GCP_DEFAULT
GOOGLE_MANAGED = identity.KIND_GCP_GOOGLE_MANAGED
ANOTHER_PROJECT = identity.KIND_GCP_ANOTHER_PROJECT

DEFAULT_WITH_EDITOR = "Default account with Editor"
DEFAULT_WITH_OWNER = "Default account with Owner"
DEFAULT_ACCOUNT = "Default account"
NOT_DEFAULT = "Not a default account"
# Said of an account that states no dog-tag and is run as by the resources of
# several applications: its application is the first of their keys in order, as
# the dog-tag of every source gives it, and every key is in the list beside it.
SHARED_OWNERSHIP = "Owned by several applications"

NO_KEYS = "No user-managed keys"
KEY_RECENT = "Within 90 days"
KEY_OLD = "Older than 90 days"
# Google's guidance is to rotate a user-managed key at least every 90 days.
KEY_ROTATION_DAYS = 90

OWNER_ROLE = "roles/owner"
EDITOR_ROLE = "roles/editor"
# The basic roles that write to everything in their scope.
BASIC_WRITE_ROLES: FrozenSet[str] = frozenset({OWNER_ROLE, EDITOR_ROLE})

GRANTS_ACCESS_SUFFIX = ".setIamPolicy"
# In one search; the custom roles beyond it are not read, and say so.
MAX_CUSTOM_ROLES = 20
_CUSTOM_ROLE_NAME = re.compile(
    r"^(projects|organizations)/[a-z0-9:.-]{1,64}/roles/[A-Za-z0-9_.]{1,64}$"
)


def custom_role_query(roles: Sequence[str]) -> str:
    """The search that returns what the custom roles ``roles`` allow, or "" when
    none of them is named as a custom role is. Restricted to those roles, so
    the permissions of no other role are returned."""
    named = sorted({role for role in roles if _CUSTOM_ROLE_NAME.fullmatch(role)})
    if not named:
        return ""
    return (
        f"policy.role.permissions:({' OR '.join(rules().custom_words)}) "
        f"AND roles:({' OR '.join(named[:MAX_CUSTOM_ROLES])})"
    )


_PREDEFINED_ROLE = re.compile(r"^roles/[A-Za-z0-9_.]{1,128}$")


def is_custom_role(role: str) -> bool:
    """Whether ``role`` is one an organisation or a project wrote: its ID is its
    author's, so it is classed by what it allows and never by its name."""
    return not _PREDEFINED_ROLE.fullmatch(role)


def _high_by_id(role: str) -> bool:
    """Whether a predefined role's ID says it administers or owns its service:
    ``roles/compute.instanceAdmin.v1`` as ``roles/compute.admin``."""
    if is_custom_role(role):
        return False
    if role in rules().high_roles:
        return True
    return rules().high_by_ending(role)


def agent_role(role: str) -> bool:
    """Whether ``role`` is one Google gives a service agent of its own."""
    held = rules()
    return role in held.agent_roles or (
        not is_custom_role(role) and role.lower().endswith(held.agent_role_endings)
    )


_PUBLIC_MEMBERS: FrozenSet[str] = frozenset({"allUsers", "allAuthenticatedUsers"})
_DEFAULT_COMPUTE = re.compile(r"^([0-9]+)-compute@developer\.gserviceaccount\.com$")
_DEFAULT_APP_ENGINE = re.compile(r"^[a-z0-9.:-]+@appspot\.gserviceaccount\.com$")
_ACCOUNT_EMAIL = re.compile(r"^[A-Za-z0-9._-]{1,128}@[A-Za-z0-9.-]{1,128}\.gserviceaccount\.com$")
# A Kubernetes service account acting through a workload identity pool.
_WORKLOAD_MEMBER = re.compile(r"^[a-z0-9.:-]{1,80}\.svc\.id\.goog\[[A-Za-z0-9._/-]{1,200}\]$")
_KEY_ID = re.compile(r"^[0-9a-f]{16,64}$")
_PROJECT_NUMBER = re.compile(r"^projects/([0-9]{1,20})$")
# Cloud Asset writes a key that never expires as the last second of this year.
_NEVER_YEAR = 9999

_LEVEL_NONE, _LEVEL_STANDARD, _LEVEL_BROAD, _LEVEL_HIGH = 0, 1, 2, 3
# Members that stand for principals this source does not read: a group's
# members, and whoever holds a basic role on a project a policy names. Any
# account may be among them.
PROJECT_ROLE_MEMBERS: Mapping[str, str] = {
    "projectOwner": "owners",
    "projectEditor": "editors",
    "projectViewer": "viewers",
}
_FEDERATED_KINDS: FrozenSet[str] = frozenset({"principal", "principalSet"})
# The kinds whose members are no service account: a person, a domain's people,
# a federated identity and a principal that was deleted and holds nothing.
_READ_KINDS: FrozenSet[str] = frozenset({"user", "domain", "deleted", *_FEDERATED_KINDS})
# The kinds an estate that hides names counts and does not name, in the words
# of one and of several.
_HIDDEN_KINDS: Mapping[str, Tuple[str, str]] = {
    "user": ("user", "users"),
    "group": ("group", "groups"),
    "domain": ("domain", "domains"),
    "federated": ("federated identity", "federated identities"),
}
NAMES_HIDDEN = "names hidden"
UNKNOWN_KIND = "principal of a kind not read"
PUBLIC_MAY_ACT = "Anyone may act as this account"
# What a project or an account says of a grant to everyone.
PUBLIC = "Public"
NOT_PUBLIC = "Not public"
# The privilege of one of Google's service agents that holds only the roles
# Google gives its service: what those roles allow is listed beside it, and
# no list of high privilege identities takes it for one of the estate's.
MANAGED_BY_GOOGLE = "Managed by Google"
_PROJECT_REFERENCE = re.compile(r"^[a-z0-9][a-z0-9:.-]{0,62}$")
_POOL_PATH = re.compile(r"^.{0,200}?Pools/")

# Said in a list that a read which was refused, or was not whole, may have added to.
MORE_NOT_REPORTED = "More may exist: Not reported"
# What stands where an address was, as in a dog tag kept as it was written.
WITHHELD = ADDRESS_PLACEHOLDER
MAX_MEMBER_LENGTH = 512
# The full names of the resources that run as an account, kept whole for the
# links to the Google Cloud source's components, and how many there are; fields
# of no Ardoq name, so they are not pushed. Beyond the bound the list is cut,
# which the number beside it shows.
RUNNER_NAMES_FIELD = "gcp_identity_runner_names"
RUNNER_TOTAL_FIELD = "gcp_identity_runner_total"
# How many of them name no account and run as it by Google's documented default.
RUNNER_DEFAULTS_FIELD = "gcp_identity_runner_defaults"
# Said of such a resource wherever an account lists it.
BY_DEFAULT = "default account, not stated by the resource"
MAX_RUNNER_NAMES = 2000
# On the project: whether every resource that may run as an account said which.
RUNNERS_READ_FIELD = "gcp_identity_runners_read"
_ADDRESS = re.compile(r"[^\s@<>()\[\],;:\"']{1,64}(?:@[^\s@<>()\[\],;:\"']{1,255})+")
_LOCAL_PART = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")


# --- Text ----------------------------------------------------------------------


def text(value: object, limit: int = values.MAX_TEXT_LENGTH) -> str:
    """``value`` as a text a node may carry: cut to the bound first, then without
    control and format characters. Anything that is not a text is empty."""
    if not isinstance(value, str):
        return ""
    cut = value[:limit]
    return "".join(c for c in cut if not unicodedata.category(c).startswith("C")).strip()


def words(value: object, limit: int = values.MAX_TEXT_LENGTH) -> str:
    """``text`` for a value people wrote, such as a display name or a
    description: one longer than ``limit`` is cut between two words, never
    inside one, and is empty when its first word is longer (ADR 0067)."""
    return text(words_within(value, limit), limit) if isinstance(value, str) else ""


def _withheld(found: "re.Match[str]") -> str:
    return found.group() if _ACCOUNT_EMAIL.fullmatch(found.group()) else WITHHELD


def redacted(value: object) -> str:
    """``words`` with every address withheld that is not a service account's,
    and no user or password of a URL."""
    whole = without_userinfo(value) if isinstance(value, str) else value
    return _ADDRESS.sub(_withheld, words(whole))


def _name_of(match: "re.Match[str]") -> str:
    return match.group().partition("@")[0]


def without_domains(value: object) -> str:
    """``text`` with every address cut at its ``@``: the name stays, the domain
    and the address go."""
    return _ADDRESS.sub(_name_of, text(value))


def principal_label(kind: str, address: str) -> str:
    """How a person or a group is named: by what stands before the ``@`` of the
    address, never by the address or its domain. A part that is not a plain
    name is not shown as it was written."""
    local = local_part(address)
    return f"{kind} {local}" if _LOCAL_PART.fullmatch(local) else f"{kind} (name not shown)"


def federated_label(value: str) -> str:
    """A federated identity by its pool and its subject or attribute, with any
    address in it cut at the ``@``."""
    shown = without_domains(_POOL_PATH.sub("", value[: values.MAX_TEXT_LENGTH]))
    return f"federated identity {shown}".strip()


# --- Members and bindings ----------------------------------------------------


def member_parts(member: str) -> Tuple[str, str]:
    """The kind and the value of a policy member: ``serviceAccount`` and an
    email, ``group`` and an address, or a public member and nothing."""
    if member in _PUBLIC_MEMBERS:
        return member, ""
    kind, _, value = member.partition(":")
    return kind, value.partition("?")[0]


def account_of(member: str) -> str:
    """The service account a member names, or "" when it names none."""
    kind, value = member_parts(member)
    if kind != "serviceAccount":
        return ""
    return value if _ACCOUNT_EMAIL.fullmatch(value) else ""


_AGENT_NAME = re.compile(r"^(?:service-)?([0-9]{1,20})$")


def agent_of_project(email: str, number: str) -> bool:
    """Whether a service agent's address names the project of ``number``:
    ``service-<number>@`` or ``<number>@``, as Google writes the agents it
    makes for a project. Any other name, and an unknown number, is not."""
    found = _AGENT_NAME.fullmatch(email.partition("@")[0])
    return bool(number) and found is not None and found.group(1) == number


def agents_own_role(email: str, role: str) -> bool:
    """Whether ``role`` is the service agent's role Google's reference says it
    grants the agent of this address's domain."""
    domain = email.partition("@")[2].lower()
    return agent_role(role) and role in rules().agent_domain_roles.get(domain, frozenset())


def is_service_agent(email: str) -> bool:
    """Whether an address is in one of the domains Google's service agent
    reference lists for the accounts of its own services. A domain that only
    looks like one of them is another project's: Google reserves no project ID
    by its beginning, so ``gcp-sa-anything`` may be anyone's project. It says
    nothing of an account the project read as its own: ask ``account_kind``."""
    return email.partition("@")[2].lower() in rules().agent_domains


def is_public(member: str) -> bool:
    return member in _PUBLIC_MEMBERS


def members_not_read(member: str) -> bool:
    """Whether ``member`` stands for principals this source does not read, any
    of which may be a service account: a group, the holders of a basic role on
    a project, a kind this source does not know and a service account member
    whose value is no address it can read."""
    if is_public(member):
        return False
    kind, value = member_parts(member)
    if kind == "serviceAccount":
        return not account_of(member) and not _WORKLOAD_MEMBER.fullmatch(value)
    return kind not in _READ_KINDS


@dataclass(frozen=True)
class Binding:
    """One role given to one member on one resource."""

    role: str
    member: str
    resource: str
    asset_type: str
    conditional: bool = False

    @property
    def at_scope(self) -> bool:
        """Whether it is set on a project, a folder or an organisation."""
        return self.asset_type in SCOPE_ASSETS

    @property
    def where(self) -> str:
        """The resource in words: ``project p``, ``folder 12`` or its last segment."""
        last = self.resource.rstrip("/").rsplit("/", 1)[-1]
        kind = SCOPE_ASSETS.get(self.asset_type)
        return f"{kind} {last}" if kind else last

    @property
    def text(self) -> str:
        suffix = " (conditional)" if self.conditional else ""
        return redacted(f"{self.role} on {self.where}{suffix}")


@dataclass(frozen=True)
class RoleClasses:
    """Which roles in use may grant access or act as a service account, as Cloud
    Asset reported from their definitions. ``known`` is False when that was not
    read for every scope: a role is then classed only by a well-known ID.
    ``custom_read`` names the custom roles whose permissions were returned, and
    ``broad_write`` those among them that write across services: a custom role
    that is in neither was not read, and is never taken for a harmless one."""

    grants_access: FrozenSet[str] = frozenset()
    acts_as: FrozenSet[str] = frozenset()
    known: bool = True
    custom_read: FrozenSet[str] = frozenset()
    broad_write: FrozenSet[str] = frozenset()
    # The roles that hold a permission the rule file names as high by itself.
    sensitive: FrozenSet[str] = frozenset()

    def acts(self, role: str) -> bool:
        """Whether ``role`` lets its holder act as a service account."""
        return role in rules().act_as_roles or role in self.acts_as

    def high(self, role: str) -> bool:
        """Whether ``role``, held on a project or above, is high privilege: a
        basic role that writes, a role that administers or owns its service, one
        that may grant access, one that may act as a service account and a
        custom role that writes across services."""
        return (
            role in BASIC_WRITE_ROLES
            or _high_by_id(role)
            or role in self.grants_access
            or role in self.broad_write
            or role in self.sensitive
            or self.acts(role)
        )

    def unread(self, role: str) -> bool:
        """Whether ``role`` is a custom role whose permissions were not returned."""
        return is_custom_role(role) and not self.high(role) and role not in self.custom_read

    def level(self, role: str) -> int:
        if self.high(role):
            return _LEVEL_HIGH
        return _LEVEL_BROAD if role in rules().broad_read_roles else _LEVEL_STANDARD


def _writes_broadly(permissions: Sequence[str]) -> bool:
    """Whether a custom role's permissions write to several services."""
    services = {
        permission.split(".", 1)[0]
        for permission in permissions
        if permission.rsplit(".", 1)[-1] not in rules().custom_read_words
    }
    return len(services) >= rules().broad_write_services


def role_classes(
    matched: Optional[Mapping[str, Sequence[str]]],
    custom: Optional[Mapping[str, Sequence[str]]] = None,
    cut: Sequence[str] = (),
    custom_cut: Sequence[str] = (),
) -> RoleClasses:
    """The classes of the roles ``matched`` names with the permissions Cloud
    Asset found in each; ``None`` is a search that was not answered. ``cut``
    names the roles with more such permissions than are read: every one of them
    grants access or acts as an account, so a role that holds more than the
    bound is taken to do both. ``custom`` names each custom role in use with
    the permissions found in it, and ``custom_cut`` those with more than are
    read, which write broadly."""
    if matched is None:
        return RoleClasses(known=False)
    found: Dict[str, List[str]] = {role: list(held) for role, held in matched.items()}
    for role, held in (custom or {}).items():
        found.setdefault(role, []).extend(held)
    grants = {
        role
        for role, permissions in found.items()
        if any(permission.endswith(GRANTS_ACCESS_SUFFIX) for permission in permissions)
    }
    acts = {
        role
        for role, permissions in found.items()
        if any(permission in rules().act_as_permissions for permission in permissions)
    }
    sensitive = {
        role
        for role, permissions in found.items()
        if any(permission in rules().high_permissions for permission in permissions)
    }
    read = {role for role in (custom or {}) if is_custom_role(role)}
    broad = {
        role for role in read if role in custom_cut or _writes_broadly((custom or {}).get(role, ()))
    }
    return RoleClasses(
        frozenset(grants | set(cut)),
        frozenset(acts | set(cut)),
        True,
        frozenset(read),
        frozenset(broad),
        frozenset(sensitive),
    )


# --- What an account is --------------------------------------------------------


def account_kind(email: str, in_project: bool) -> str:
    """Whether an account is one the project's owners made, one Google made for
    them as a default, one Google manages for a service or one of another
    project. An account the project read as its own is never Google's, whatever
    its address looks like: a service agent lives in a project of Google's."""
    if in_project:
        default = _DEFAULT_COMPUTE.fullmatch(email) or _DEFAULT_APP_ENGINE.fullmatch(email)
        return DEFAULT_ACCOUNT_KIND if default else USER_MANAGED
    return GOOGLE_MANAGED if is_service_agent(email) else ANOTHER_PROJECT


def default_account_status(kind: str, roles_at_scope: Sequence[str], whole: bool) -> str:
    """Whether a default account still holds the basic role Google gave it.
    ``whole`` is False when a role it holds may not have been read: it is then
    never said to hold neither."""
    if kind != DEFAULT_ACCOUNT_KIND:
        return NOT_DEFAULT
    if OWNER_ROLE in roles_at_scope:
        return DEFAULT_WITH_OWNER
    if EDITOR_ROLE in roles_at_scope:
        return DEFAULT_WITH_EDITOR
    return DEFAULT_ACCOUNT if whole else identity.NOT_REPORTED


def project_number(value: object) -> str:
    """The number in ``projects/<number>``, as a search result names its project."""
    found = _PROJECT_NUMBER.fullmatch(value) if isinstance(value, str) else None
    return found.group(1) if found else ""


# --- Keys ----------------------------------------------------------------------


@dataclass(frozen=True)
class Key:
    """A user-managed key: its ID, its dates and its state, never its material.
    ``never`` says Cloud Asset wrote that it does not lapse; a key with no
    ``expires`` that is not ``never`` has a date that was not read. ``read`` is
    False for a key whose document Cloud Asset did not return."""

    key_id: str
    created: Optional[datetime]
    expires: Optional[datetime]
    disabled: bool
    algorithm: str = ""
    origin: str = ""
    never: bool = False
    read: bool = True

    def age_days(self, now: datetime) -> Optional[int]:
        return max((now - self.created).days, 0) if self.created is not None else None

    @property
    def lapse_known(self) -> bool:
        return self.never or self.expires is not None

    def usable(self, now: datetime) -> bool:
        """Whether it may still sign; a key whose date was not read is taken to."""
        return self.expires is None or self.expires > now

    @property
    def text(self) -> str:
        if self.expires is not None:
            when = f"expires {self.expires.date().isoformat()}"
        else:
            when = "expires never" if self.never else "expiry not reported"
        state = " disabled" if self.disabled else ""
        return f"key {self.key_id or 'without a readable ID'} {when}{state}"


def key_of(name: str, document: Mapping[str, Any], read: bool = True) -> Optional[Key]:
    """The key a Cloud Asset document describes, or None for one Google manages.
    Only its ID, algorithm, origin, dates and state are read: the document holds
    no key material, and nothing else of it is kept. ``read`` is False for a
    key whose document was not returned."""
    key_type = text(document.get("keyType"))
    if key_type and key_type != "USER_MANAGED":
        return None
    key_id = text(name.rstrip("/").rsplit("/", 1)[-1][: values.MAX_TEXT_LENGTH]).lower()
    expires = values.moment_of(text(document.get("validBeforeTime")))
    never = expires is not None and expires.year >= _NEVER_YEAR
    return Key(
        key_id=key_id if _KEY_ID.fullmatch(key_id) else "",
        created=values.moment_of(text(document.get("validAfterTime"))),
        expires=None if never else expires,
        disabled=document.get("disabled") is True,
        algorithm=text(document.get("keyAlgorithm")),
        origin=text(document.get("keyOrigin")),
        never=never,
        read=read,
    )


def _age_status(age: Optional[int]) -> str:
    if age is None:
        return identity.NOT_REPORTED
    return KEY_OLD if age > KEY_ROTATION_DAYS else KEY_RECENT


def _expiry_status(key: Key, now: datetime) -> str:
    if key.never:
        return identity.VALID
    if key.expires is None:
        # A date that is missing or cannot be read is not a key that never lapses.
        return identity.NOT_REPORTED
    if key.expires <= now:
        return identity.EXPIRED
    soon = (key.expires - now).days <= identity.CREDENTIAL_WARNING_DAYS
    return identity.EXPIRES_SOON if soon else identity.VALID


def key_fields(key: Key, now: datetime) -> Dict[str, Any]:
    """What one key's node says: when it was made and lapses, whether it is in
    force and how long it has gone without rotation."""
    fields: Dict[str, Any] = {
        "identity_credential_status": _expiry_status(key, now),
        "gcp_key_age_status": _age_status(key.age_days(now)),
    }
    if key.read:
        fields["identity_enabled"] = not key.disabled
    if key.created is not None:
        fields["identity_created"] = key.created.date().isoformat()
        fields["gcp_key_age_days"] = key.age_days(now)
    if key.expires is not None:
        fields["identity_credential_expires"] = key.expires.date().isoformat()
    if key.algorithm:
        fields["gcp_key_algorithm"] = key.algorithm
    if key.origin:
        fields["gcp_key_origin"] = key.origin
    return fields


def account_key_fields(keys: Sequence[Key], now: datetime, whole: bool = True) -> Dict[str, Any]:
    """The count, the next expiry, the standing and the age of an account's
    user-managed keys. A disabled key is counted and listed and can sign nothing,
    so the standing and the age are those of the keys in force. ``whole`` is
    False when a key was read that no account could be given: an account is then
    never said to hold none, its keys are not counted, and its standing and age
    say ``Not reported`` unless the keys that were placed already show the
    worst there is to show (a key lapsed or about to, a key past rotation)."""
    fields: Dict[str, Any] = {}
    if whole:
        fields["identity_credential_count"] = len(keys)
    if keys:
        texts = values.bounded([key.text for key in keys])
        fields["identity_credentials"] = texts if whole else [*texts, MORE_NOT_REPORTED]
    in_force = [key for key in keys if not key.disabled]
    if not in_force:
        fields["identity_credential_status"] = (
            identity.NO_CREDENTIALS if whole else identity.NOT_REPORTED
        )
        fields["gcp_key_age_status"] = NO_KEYS if whole else identity.NOT_REPORTED
        return fields
    unknown = [key for key in in_force if not key.lapse_known]
    expiries = sorted(key.expires for key in in_force if key.expires is not None)
    live = [expires for expires in expiries if expires > now]
    lapsed = [expires for expires in expiries if expires <= now]
    if not unknown and whole:
        fields["identity_expired_credentials"] = len(lapsed)
    if expiries:
        # The next key to lapse; when every one has, the last that did.
        nearest = live[0] if live else lapsed[-1]
        fields["identity_credential_expires"] = nearest.date().isoformat()
    if lapsed and len(lapsed) == len(in_force):
        status = identity.EXPIRED
    elif live and (live[0] - now).days <= identity.CREDENTIAL_WARNING_DAYS:
        status = identity.EXPIRES_SOON
    elif unknown:
        status = identity.NOT_REPORTED
    else:
        status = identity.VALID
    if not whole and status not in (identity.EXPIRED, identity.EXPIRES_SOON):
        status = identity.NOT_REPORTED
    fields["identity_credential_status"] = status
    # A lapsed key signs nothing either: the age is of the keys that still can.
    usable = [key for key in in_force if key.usable(now)]
    ages = [key.age_days(now) for key in usable]
    known = [age for age in ages if age is not None]
    oldest = max(known, default=None)
    if oldest is not None and oldest > KEY_ROTATION_DAYS:
        # The oldest key found is past rotation whatever else was not read.
        fields["gcp_key_age_days"] = oldest
        fields["gcp_key_age_status"] = KEY_OLD
    elif not whole or len(known) < len(ages):
        fields["gcp_key_age_status"] = identity.NOT_REPORTED
    elif oldest is None:
        fields["gcp_key_age_status"] = NO_KEYS
    else:
        fields["gcp_key_age_days"] = oldest
        fields["gcp_key_age_status"] = _age_status(oldest)
    return fields


# --- Privilege -------------------------------------------------------------------


@dataclass(frozen=True)
class Reach:
    """How much of what an account may hold was read. ``ancestors`` is False when
    a folder or the organisation above the project could not be searched, or a
    policy was not read whole, and ``group_level`` is the highest class of role
    held on a project or above by members that are not read (a group, the
    holders of a basic role on a project): an account classed lower may hold
    more than was found. ``group_writes`` says they hold a basic role that
    writes."""

    classes: RoleClasses = field(default_factory=RoleClasses)
    ancestors: bool = True
    group_level: int = _LEVEL_NONE
    group_writes: bool = False

    @property
    def grants_whole(self) -> bool:
        """Whether every grant that lets its holder act as an account was found."""
        return self.ancestors and self.classes.known


def reach_of(bindings: Sequence[Binding], classes: RoleClasses, ancestors: bool) -> Reach:
    """The reach of one read, with what the members it does not read hold."""
    groups = [binding for binding in bindings if members_not_read(binding.member)]
    at_scope = [binding for binding in groups if binding.at_scope]
    return Reach(
        classes,
        ancestors,
        # A custom role that was not read may be anything, so it is the most.
        max(
            (
                _LEVEL_HIGH if classes.unread(binding.role) else classes.level(binding.role)
                for binding in at_scope
            ),
            default=_LEVEL_NONE,
        ),
        any(binding.role in BASIC_WRITE_ROLES for binding in at_scope),
    )


def privilege_fields(
    held: Sequence[Binding],
    acts_as_high: Sequence[str],
    reach: Reach,
    unsure: bool = False,
    loud: Sequence[str] = (),
) -> Dict[str, Any]:
    """What an account may do in the project read and above it, and how far that
    reaches. ``held`` is every binding that names the account or everyone;
    ``acts_as_high`` the high privilege accounts it may act as. A binding on a
    single resource is listed and never makes an account high. The roles are
    counted only when those above the project were read too.

    ``unsure`` says members that are not read may act as a high privilege
    account, and the account may be among them: it is then never called less
    than high. ``loud`` are facts of the account itself that are said among the
    reasons whatever its level, such as that anyone may act as it."""
    at_scope = [binding for binding in held if binding.at_scope]
    reasons = [binding.text for binding in at_scope if reach.classes.high(binding.role)]
    reasons += [f"May act as {email}, which is high privilege" for email in acts_as_high]
    fields: Dict[str, Any] = {}
    roles = values.bounded([binding.text for binding in held])
    if reach.ancestors:
        fields["identity_permission_count"] = len(held)
    else:
        roles.append(MORE_NOT_REPORTED)
    if roles:
        fields["identity_permissions"] = roles
    levels = [reach.classes.level(binding.role) for binding in at_scope]
    own = max(levels, default=_LEVEL_STANDARD if held else _LEVEL_NONE)
    unread = any(reach.classes.unread(binding.role) for binding in at_scope)
    if reasons:
        fields["identity_privilege"] = identity.HIGH_PRIVILEGE
    elif (
        not reach.classes.known
        or not reach.ancestors
        or reach.group_level > own
        or unread
        or unsure
    ):
        fields["identity_privilege"] = identity.NOT_REPORTED
    elif own == _LEVEL_BROAD:
        fields["identity_privilege"] = identity.BROAD_READ
    else:
        fields["identity_privilege"] = identity.STANDARD if held else identity.NO_PERMISSIONS
    if reasons or loud:
        fields["identity_high_privilege"] = values.bounded([*reasons, *loud])
    return fields


# --- Impersonation -----------------------------------------------------------------


def _hidden_kind(member: str) -> str:
    """The kind an estate that hides names counts ``member`` under, or ""."""
    kind = member_parts(member)[0]
    if kind in _FEDERATED_KINDS:
        return "federated"
    return kind if kind in _HIDDEN_KINDS else ""


def _holder(member: str, own: FrozenSet[str]) -> str:
    """How one member that may act as an account is named. Every member is
    named: a service account by its address (one of Google's own is said to be
    one), a person or a group by ``principal_label``, a domain by its name, a
    federated identity by its pool and subject, the holders of a basic role on
    a project as that, and any other kind as a kind that is not read. ``own``
    are the accounts of the project read, which are never Google's."""
    kind, value = member_parts(member)
    if kind == "serviceAccount":
        if account_of(member):
            agent = value not in own and is_service_agent(value)
            return f"Google service agent {value}" if agent else value
        return value if _WORKLOAD_MEMBER.fullmatch(value) else UNKNOWN_KIND
    if kind in ("user", "group"):
        return principal_label(kind, value)
    if kind == "domain":
        # One word, an identifier: it is not read as words.
        return f"domain {_ADDRESS.sub(_withheld, text(value))}"
    if kind in _PUBLIC_MEMBERS:
        return kind
    if kind in _FEDERATED_KINDS:
        return federated_label(value)
    if kind in PROJECT_ROLE_MEMBERS:
        project = value if _PROJECT_REFERENCE.fullmatch(value) else "not named"
        return f"{PROJECT_ROLE_MEMBERS[kind]} of project {project}"
    return UNKNOWN_KIND


def _hidden_summary(counts: Mapping[str, int]) -> str:
    """``3 users, 1 group (names hidden)``: how many of each kind, and no name."""
    parts = [
        f"{counts[kind]} {words[0] if counts[kind] == 1 else words[1]}"
        for kind, words in _HIDDEN_KINDS.items()
        if counts.get(kind)
    ]
    return f"{', '.join(parts)} ({NAMES_HIDDEN})" if parts else ""


def impersonator_fields(
    grants: Sequence[Binding],
    whole: bool = True,
    hidden: bool = False,
    own: FrozenSet[str] = frozenset(),
) -> Dict[str, Any]:
    """Who may act as an account, one entry for each with the roles that let it.
    No member is left out, so the list and the count agree. ``whole`` is False
    when a grant may not have been read: the holders are then not counted, and
    the list says that more may exist. ``hidden`` is an estate that holds no
    person's name: people, groups, domains and federated identities are then
    counted by kind in one entry and none is named; the count stays exact."""
    roles: Dict[str, List[str]] = {}
    for grant in grants:
        roles.setdefault(grant.member, []).append(grant.text)
    entries: List[str] = []
    counts: Dict[str, int] = {}
    for member, held in roles.items():
        kind = _hidden_kind(member) if hidden else ""
        if kind:
            counts[kind] = counts.get(kind, 0) + 1
        else:
            entries.append(text(f"{_holder(member, own)} ({'; '.join(sorted(held))})"))
    named = values.bounded(entries)
    summary = _hidden_summary(counts)
    if summary:
        named.append(summary)
    fields: Dict[str, Any] = {}
    if whole:
        fields["gcp_impersonator_count"] = len(roles)
    else:
        named.append(MORE_NOT_REPORTED)
    if named:
        fields["gcp_impersonated_by"] = named
    return fields


# --- Activity ----------------------------------------------------------------------


def activity_fields(
    name: str, activity: Optional[Mapping[str, Optional[datetime]]], now: datetime
) -> Dict[str, Any]:
    """When an account or a key last authenticated and whether that is recent.
    ``activity`` holds the last authentication of each resource the report
    names, None for one it names with none; a resource it does not name, like a
    report that was not read, says ``Not reported``."""
    if activity is None or name not in activity:
        return {"identity_activity": identity.NOT_REPORTED}
    return values.activity_fields(activity[name], now)


# --- What runs as an account ---------------------------------------------------------

# For each asset type that runs as a service account, where its document names
# the account. Compute Engine and GKE were read live on 2026-12-19; Cloud Run and
# Cloud Functions are as their REST references describe them, in both versions
# Cloud Asset may return.
_RUNS_AS_PATHS: Mapping[str, Tuple[Tuple[str, ...], ...]] = {
    "compute.googleapis.com/Instance": (("serviceAccounts", "email"),),
    "compute.googleapis.com/InstanceTemplate": (("properties", "serviceAccounts", "email"),),
    "container.googleapis.com/NodePool": (("config", "serviceAccount"),),
    "container.googleapis.com/Cluster": (("nodeConfig", "serviceAccount"),),
    "run.googleapis.com/Service": (
        ("spec", "template", "spec", "serviceAccountName"),
        ("template", "serviceAccount"),
    ),
    "run.googleapis.com/Job": (
        ("spec", "template", "spec", "template", "spec", "serviceAccountName"),
        ("template", "template", "serviceAccount"),
    ),
    "cloudfunctions.googleapis.com/CloudFunction": (("serviceAccountEmail",),),
    "cloudfunctions.googleapis.com/Function": (("serviceConfig", "serviceAccountEmail"),),
}
RUNS_AS_ASSET_TYPES: Tuple[str, ...] = tuple(_RUNS_AS_PATHS)
# The types whose document writes the Compute Engine default account as this word.
_DEFAULT_ALIAS_TYPES: FrozenSet[str] = frozenset(
    {
        "compute.googleapis.com/Instance",
        "compute.googleapis.com/InstanceTemplate",
        "container.googleapis.com/NodePool",
        "container.googleapis.com/Cluster",
    }
)
_DEFAULT_ALIAS = "default"
_CLUSTER_ASSET = "container.googleapis.com/Cluster"
_WORKLOAD_POOL = re.compile(r"^[a-z0-9.:-]{1,80}\.svc\.id\.goog$")


def _at(document: object, path: Sequence[str]) -> List[str]:
    """Every text at ``path`` of ``document``, a list on the way being followed
    into each of its items."""
    if not path:
        # Cut before any pattern is tried on it.
        return [document[: values.MAX_TEXT_LENGTH]] if isinstance(document, str) else []
    if isinstance(document, list):
        found: List[str] = []
        items = cast(List[object], document)
        for item in items[: values.MAX_LIST_LENGTH]:
            found.extend(_at(item, path))
        return found
    if is_json_object(document):
        return _at(document.get(path[0]), path[1:])
    return []


# The types that run as a default account when their document names none.
_RUN_ASSETS: FrozenSet[str] = frozenset({"run.googleapis.com/Service", "run.googleapis.com/Job"})
_FUNCTION_V1_ASSET = "cloudfunctions.googleapis.com/CloudFunction"
_FUNCTION_V2_ASSET = "cloudfunctions.googleapis.com/Function"
DEFAULTED_ASSET_TYPES: FrozenSet[str] = frozenset(
    {*_RUN_ASSETS, _FUNCTION_V1_ASSET, _FUNCTION_V2_ASSET}
)
_GENERATION_1, _GENERATION_2 = "GEN_1", "GEN_2"
# A project ID as an address holds it; one scoped to a domain is written another way.
_PLAIN_PROJECT_ID = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")


def documented_default(
    asset_type: str, document: Mapping[str, Any], number: str, project_id: str
) -> str:
    """The account a resource whose document names none runs as, by the rule
    Google documents, or "" where the rule cannot be applied to what was read.

    A Cloud Run service or job, and a function of the second generation, run as
    the Compute Engine default account of the project's number; a function of
    the first generation as the App Engine default account of the project's ID
    (the reference of each API, read 2026-12-19). No organisation policy changes
    which account that is. A function the newer API returns says its generation;
    one that does not is not guessed."""
    compute = f"{number}-compute@developer.gserviceaccount.com" if number else ""
    app_engine = (
        f"{project_id}@appspot.gserviceaccount.com"
        if _PLAIN_PROJECT_ID.fullmatch(project_id)
        else ""
    )
    if asset_type in _RUN_ASSETS:
        return compute
    if asset_type == _FUNCTION_V1_ASSET:
        return app_engine
    if asset_type == _FUNCTION_V2_ASSET:
        generation = document.get("environment")
        if generation == _GENERATION_2:
            return compute
        if generation == _GENERATION_1:
            return app_engine
    return ""


def names_default_alias(asset_type: str, document: Mapping[str, Any]) -> bool:
    """Whether ``document`` says the resource runs as the Compute Engine default
    account by the word Google writes for it, which names the account only
    beside the project's number."""
    return asset_type in _DEFAULT_ALIAS_TYPES and any(
        value.strip() == _DEFAULT_ALIAS
        for path in _RUNS_AS_PATHS.get(asset_type, ())
        for value in _at(document, path)
    )


def _stated_at(document: object, path: Sequence[str]) -> List[object]:
    """Every value at ``path`` of ``document`` that states something, whatever
    its type; a list on the way is followed into each of its items."""
    if not path:
        return [] if document in (None, "", [], {}) else [document]
    if isinstance(document, list):
        found: List[object] = []
        for item in cast(List[object], document)[: values.MAX_LIST_LENGTH]:
            found.extend(_stated_at(item, path))
        return found
    if is_json_object(document):
        return _stated_at(document.get(path[0]), path[1:])
    return []


def states_unreadable_account(asset_type: str, document: Mapping[str, Any]) -> bool:
    """Whether ``document`` names, where its type names the account it runs as,
    something that is no service account's address: a Kubernetes name, another
    kind of address, a value that is no text. The resource then runs as an
    account this source cannot tell, and never as the documented default."""
    for path in _RUNS_AS_PATHS.get(asset_type, ()):
        for value in _stated_at(document, path):
            if not isinstance(value, str):
                return True
            stated = value[: values.MAX_TEXT_LENGTH].strip()
            alias = stated == _DEFAULT_ALIAS and asset_type in _DEFAULT_ALIAS_TYPES
            if stated and not alias and not _ACCOUNT_EMAIL.fullmatch(stated):
                return True
    return False


_ACCOUNT_LEAVES: Tuple[str, ...] = ("email", "uniqueId")
_KEY_LEAVES: Tuple[str, ...] = (
    "keyType",
    "validAfterTime",
    "validBeforeTime",
    "keyAlgorithm",
    "keyOrigin",
)
# What a record keeps of a resource that runs as an account: the account, whether
# it is the documented default and not the resource's own word, and whether the
# resource runs as a default account that what was read does not tell.
RUNS_AS_ACCOUNT, RUNS_AS_DEFAULT, RUNS_AS_UNDECIDED = "account", "byDefault", "undecided"


def kept_document(
    asset_type: str, document: Mapping[str, Any], number: str, project_id: str
) -> Dict[str, Any]:
    """The few values this source needs of a resource's document, so the
    document itself is not held: of an account its address, ID and state, of a
    key its type, dates, algorithm, origin and state, of a resource that runs
    as an account which one. Nothing else of a document is kept."""
    if asset_type == ACCOUNT_ASSET:
        kept: Dict[str, Any] = {name: text(document.get(name)) for name in _ACCOUNT_LEAVES}
        kept["disabled"] = document.get("disabled") is True
        return kept
    if asset_type == KEY_ASSET:
        kept = {name: text(document.get(name)) for name in _KEY_LEAVES}
        kept["disabled"] = document.get("disabled") is True
        return kept
    stated = runs_as(asset_type, document, number).get("gcp_service_account")
    if isinstance(stated, str):
        return {RUNS_AS_ACCOUNT: stated, RUNS_AS_DEFAULT: False, RUNS_AS_UNDECIDED: False}
    if states_unreadable_account(asset_type, document):
        # The resource names something, and it is not an account this source
        # can read: nothing is guessed, least of all the default.
        return {RUNS_AS_ACCOUNT: "", RUNS_AS_DEFAULT: False, RUNS_AS_UNDECIDED: True}
    default = (
        documented_default(asset_type, document, number, project_id)
        if asset_type in DEFAULTED_ASSET_TYPES
        else ""
    )
    undecided = not default and (
        asset_type in DEFAULTED_ASSET_TYPES or names_default_alias(asset_type, document)
    )
    return {
        RUNS_AS_ACCOUNT: default,
        RUNS_AS_DEFAULT: bool(default),
        RUNS_AS_UNDECIDED: undecided,
    }


def runs_as(asset_type: str, document: Mapping[str, Any], number: str) -> Dict[str, Any]:
    """The service account a resource runs as, from its own document, and a GKE
    cluster's workload identity pool. ``number`` is the project's, which names
    its Compute Engine default account where the document says ``default``. A
    document that names no account says nothing: none is guessed."""
    fields: Dict[str, Any] = {}
    for path in _RUNS_AS_PATHS.get(asset_type, ()):
        for value in _at(document, path):
            email = value.strip()
            if email == _DEFAULT_ALIAS and asset_type in _DEFAULT_ALIAS_TYPES and number:
                email = f"{number}-compute@developer.gserviceaccount.com"
            if _ACCOUNT_EMAIL.fullmatch(email):
                fields["gcp_service_account"] = email
                break
        if fields:
            break
    if asset_type == _CLUSTER_ASSET:
        pools = _at(document, ("workloadIdentityConfig", "workloadPool"))
        if pools and _WORKLOAD_POOL.fullmatch(pools[0].strip()):
            fields["gcp_workload_identity_pool"] = pools[0].strip()
    return fields
