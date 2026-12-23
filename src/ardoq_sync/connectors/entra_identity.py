"""What the Entra ID source says of an application's identity (ADR 0047).

Pure functions over the records Microsoft Graph and Azure Resource Manager
returned: no request is made here. Each takes what was read and gives the fields
an architect acts on: who owns the identity, when its credentials expire, which
permissions and roles it holds, whether a Conditional Access policy covers it
and when it last signed in. Only metadata is kept: of a credential its kind, its
key ID and its expiry date, never its value, its hint or its label.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync import identity_attributes as shared
from ardoq_sync.connectors.entra_roles import (
    BROAD_AZURE_ROLE_IDS,
    PRIVILEGED_DIRECTORY_ACTIONS,
    PRIVILEGED_DIRECTORY_ROLE_IDS,
    SYNCHRONISATION_DIRECTORY_ROLE_IDS,
)
from ardoq_sync.connectors.identity_values import MAX_LIST_LENGTH as MAX_LIST_LENGTH
from ardoq_sync.connectors.identity_values import MAX_TEXT_LENGTH as MAX_TEXT_LENGTH
from ardoq_sync.connectors.identity_values import activity_fields, cut_words, reasons_shown
from ardoq_sync.connectors.identity_values import bounded as bounded
from ardoq_sync.connectors.identity_values import moment_of as moment_of
from ardoq_sync.connectors.identity_values import name_of as name_of
from ardoq_sync.connectors.identity_values import named as named
from ardoq_sync.connectors.identity_values import records_of as records_of
from ardoq_sync.connectors.identity_values import text_of as text_of
from ardoq_sync.connectors.identity_values import texts_of as texts_of
from ardoq_sync.utils.json_types import is_json_object

# The tenant Microsoft publishes its own applications from.
MICROSOFT_TENANT_IDS = frozenset(
    {"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"}
)
CREDENTIAL_WARNING_DAYS = shared.CREDENTIAL_WARNING_DAYS
UNUSED_AFTER_DAYS = shared.UNUSED_AFTER_DAYS
# The scopes of one delegated grant: far more than Microsoft Graph defines.
MAX_GRANT_SCOPES = 2000
# The app role an assignment names when the resource defines no roles.
DEFAULT_ACCESS_ROLE_ID = "00000000-0000-0000-0000-000000000000"

# The words every identity source uses (ADR 0054), under the names this module
# has always had for them.
NOT_REPORTED = shared.NOT_REPORTED
OWNED = shared.OWNED
NO_OWNER = shared.NO_OWNER
NO_CREDENTIALS = shared.NO_CREDENTIALS
VALID = shared.VALID
EXPIRES_SOON = shared.EXPIRES_SOON
EXPIRED = shared.EXPIRED
PLATFORM_MANAGED = "Managed by Azure"
HIGH_PRIVILEGE = shared.HIGH_PRIVILEGE
HIGH_PRIVILEGE_REQUESTED = "High privilege requested"
BROAD_READ = shared.BROAD_READ
BROAD_READ_REQUESTED = "Broad read requested"
STANDARD = shared.STANDARD
NO_PERMISSIONS = shared.NO_PERMISSIONS
COVERED = "Covered"
REPORT_ONLY = "Report only"
NO_POLICY = "No Conditional Access policy"
NOT_APPLICABLE = shared.NOT_APPLICABLE
ACTIVE = shared.ACTIVE
UNUSED = shared.UNUSED
NO_SIGN_IN = shared.NO_SIGN_IN
THIS_TENANT = "This tenant"
ANOTHER_TENANT = "Another tenant"
MICROSOFT = "Microsoft"
KIND_APPLICATION = shared.KIND_ENTRA_APPLICATION
KIND_SERVICE_PRINCIPAL = shared.KIND_ENTRA_SERVICE_PRINCIPAL
SYSTEM_ASSIGNED = shared.KIND_ENTRA_SYSTEM_ASSIGNED
USER_ASSIGNED = shared.KIND_ENTRA_USER_ASSIGNED

APPLICATION = "application"
DELEGATED_ALL = "delegated, all users"
DELEGATED_ONE = "delegated, one user"
REQUESTED_APPLICATION = "requested, application"
REQUESTED_DELEGATED = "requested, delegated"
# A delegated grant to one user reaches only what that user can; it is not counted.
_COUNTED_KINDS = frozenset({APPLICATION, DELEGATED_ALL, REQUESTED_APPLICATION, REQUESTED_DELEGATED})
# What a permission does is the second part of a dotted value (User.ReadWrite.All,
# Directory.Write.Restricted), the first being what it is held on, whose name
# may itself hold a verb (RoleManagement.Read.All); a value with no dot
# (user_impersonation, access_as_user, Admin) is all action. One that changes,
# creates, removes, sends, takes out in bulk, administers or acts as the
# signed-in user is high privilege.
_ACTS = re.compile(
    r"write|update|create|delete|restore|enabledisable|invite|send|manage(?!r)|fullcontrol"
    r"|full_?access|accessasuser|access_as_user|impersonat|export|import|privileged"
    r"|addremove|remove|revoke|command|edit|migrat|archive|upload|activate|admin",
    re.IGNORECASE,
)
_READS = re.compile(r"read", re.IGNORECASE)
_APPLICATION_KINDS = frozenset({APPLICATION, REQUESTED_APPLICATION})
# What an Azure role must allow to control what it is assigned over: everything,
# every write, or the granting of roles.
_CONTROLS = re.compile(
    r"\*|\*/write|microsoft\.authorization/(\*|\*/write|elevateaccess/action"
    r"|role(assignments|definitions)/(\*|write))",
    re.IGNORECASE,
)
_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
_SUBSCRIPTION_SCOPE = re.compile(r"/subscriptions/[^/]+", re.IGNORECASE)
_MANAGEMENT_GROUP_SCOPE = "/providers/microsoft.management/managementgroups/"


# --- Owners ----------------------------------------------------------------


def owner_fields(owners: Optional[Sequence[Mapping[str, Any]]]) -> Dict[str, Any]:
    """How many owners an identity has, their display names and whether it has any.
    An owner's address is never read. ``None`` is owners that were not returned,
    which is not the same as none: the identity then says so, not "No owner"."""
    if owners is None:
        return {"identity_ownership": NOT_REPORTED}
    names = bounded([text_of(owner.get("displayName")) for owner in owners])
    fields: Dict[str, Any] = {
        "entra_owner_count": len(owners),
        "identity_ownership": OWNED if owners else NO_OWNER,
    }
    if names:
        fields["entra_owners"] = names
    return fields


# --- Credentials -----------------------------------------------------------


def credential_fields(record: Mapping[str, Any], now: datetime) -> Dict[str, Any]:
    """The count, the next expiry and the standing of an identity's secrets and
    certificates. Of each, only its kind, key ID and expiry date are kept."""
    expiries: List[datetime] = []
    described: List[str] = []
    for key, kind in (("passwordCredentials", "secret"), ("keyCredentials", "certificate")):
        for credential in records_of(record.get(key)):
            expires = moment_of(credential.get("endDateTime"))
            # A key ID is a GUID; anything else is not copied.
            key_id = text_of(credential.get("keyId"))
            key_id = key_id.lower() if _GUID.fullmatch(key_id) else ""
            when = expires.date().isoformat() if expires else "never"
            described.append(f"{kind} {key_id} expires {when}".replace("  ", " "))
            if expires is not None:
                expiries.append(expires)
    fields: Dict[str, Any] = {"identity_credential_count": len(described)}
    if not described:
        fields["identity_credential_status"] = NO_CREDENTIALS
        return fields
    fields["identity_credentials"] = bounded(described)
    live = sorted(expires for expires in expiries if expires > now)
    lapsed = sorted(expires for expires in expiries if expires <= now)
    fields["identity_expired_credentials"] = len(lapsed)
    if not expiries:
        fields["identity_credential_status"] = VALID
        return fields
    # The next credential to lapse; when every one has, the last that did.
    nearest = live[0] if live else lapsed[-1]
    fields["identity_credential_expires"] = nearest.date().isoformat()
    if not live and len(lapsed) == len(described):
        fields["identity_credential_status"] = EXPIRED
    elif live and (nearest - now).days <= CREDENTIAL_WARNING_DAYS:
        fields["identity_credential_status"] = EXPIRES_SOON
    else:
        fields["identity_credential_status"] = VALID
    return fields


# --- Permissions -----------------------------------------------------------


@dataclass(frozen=True)
class Permission:
    """One permission an identity holds on, or asks of, a resource application."""

    resource: str
    resource_id: str
    value: str
    kind: str
    # Whether the resource defines the role or scope; when it does not, ``value``
    # is its ID and what it allows is not known.
    defined: bool = True

    @property
    def text(self) -> str:
        return cut_words(f"{self.resource}: {self.value} ({self.kind})")

    @property
    def _action(self) -> str:
        parts = self.value.split(".")
        return parts[1] if len(parts) > 1 else self.value

    @property
    def counted(self) -> bool:
        return self.kind in _COUNTED_KINDS

    @property
    def high(self) -> bool:
        return self.counted and self.defined and bool(_ACTS.search(self._action))

    @property
    def broad_read(self) -> bool:
        """Whether this is an application permission that reads: it reads for the
        whole tenant, every mailbox or every file, with no user to bound it."""
        return (
            self.kind in _APPLICATION_KINDS
            and self.defined
            and not self.high
            and bool(_READS.search(self._action))
        )


@dataclass
class Resources:
    """The applications permissions are granted on, by object ID and by app ID,
    with the names of the roles and scopes each defines."""

    by_id: Dict[str, Dict[str, Any]] = field(default_factory=dict[str, Dict[str, Any]])
    by_app_id: Dict[str, Dict[str, Any]] = field(default_factory=dict[str, Dict[str, Any]])
    _names: Dict[str, Dict[str, str]] = field(default_factory=dict[str, Dict[str, str]])

    @classmethod
    def of(cls, service_principals: Sequence[Mapping[str, Any]]) -> "Resources":
        resources = cls()
        for principal in service_principals:
            object_id = text_of(principal.get("id"))
            if not object_id:
                continue
            record = dict(principal)
            resources.by_id[object_id] = record
            app_id = text_of(principal.get("appId"))
            if app_id:
                resources.by_app_id[app_id] = record
        return resources

    def name(self, record: Optional[Mapping[str, Any]], fallback: str) -> str:
        return (name_of(record.get("displayName")) if record else "") or fallback

    def permission_name(self, record: Optional[Mapping[str, Any]], permission_id: str) -> str:
        """The value of the role or scope ``permission_id`` on ``record``; its ID when
        the resource was not read or does not define it."""
        if permission_id == DEFAULT_ACCESS_ROLE_ID:
            return "Default access"
        if record is None:
            return permission_id
        object_id = text_of(record.get("id"))
        if object_id not in self._names:
            self._names[object_id] = {
                text_of(item.get("id")): text_of(item.get("value"))
                for key in ("appRoles", "oauth2PermissionScopes")
                for item in records_of(record.get(key))
            }
        return self._names[object_id].get(permission_id) or permission_id

    def defines(self, record: Optional[Mapping[str, Any]], permission_id: str) -> bool:
        """Whether ``permission_id`` is a role or scope the resource was read to define."""
        return self.permission_name(record, permission_id) != permission_id


def granted_permissions(
    principal: Mapping[str, Any],
    grants: Sequence[Mapping[str, Any]],
    resources: Resources,
) -> List[Permission]:
    """The application permissions assigned to ``principal`` and the delegated
    permissions consented for it."""
    found: List[Permission] = []
    for assignment in records_of(principal.get("appRoleAssignments")):
        resource_id = text_of(assignment.get("resourceId"))
        resource = resources.by_id.get(resource_id)
        role_id = text_of(assignment.get("appRoleId"))
        found.append(
            Permission(
                resources.name(resource, text_of(assignment.get("resourceDisplayName"))),
                resource_id,
                resources.permission_name(resource, role_id),
                APPLICATION,
                resources.defines(resource, role_id),
            )
        )
    for grant in grants:
        resource_id = text_of(grant.get("resourceId"))
        resource = resources.by_id.get(resource_id)
        kind = DELEGATED_ALL if grant.get("consentType") == "AllPrincipals" else DELEGATED_ONE
        # The scope is one text of many names: it is split before anything is
        # bounded, so that a long grant loses none of them.
        raw: object = grant.get("scope")
        for scope in (raw.split() if isinstance(raw, str) else [])[:MAX_GRANT_SCOPES]:
            found.append(
                Permission(
                    resources.name(resource, resource_id),
                    resource_id,
                    scope[:MAX_TEXT_LENGTH],
                    kind,
                )
            )
    return found


def requested_permissions(application: Mapping[str, Any], resources: Resources) -> List[Permission]:
    """The permissions an app registration asks for, granted or not."""
    found: List[Permission] = []
    for requirement in records_of(application.get("requiredResourceAccess")):
        app_id = text_of(requirement.get("resourceAppId"))
        resource = resources.by_app_id.get(app_id)
        resource_id = text_of(resource.get("id")) if resource else ""
        for access in records_of(requirement.get("resourceAccess")):
            kind = REQUESTED_APPLICATION if access.get("type") == "Role" else REQUESTED_DELEGATED
            access_id = text_of(access.get("id"))
            found.append(
                Permission(
                    resources.name(resource, app_id),
                    resource_id,
                    resources.permission_name(resource, access_id),
                    kind,
                    resources.defines(resource, access_id),
                )
            )
    return found


def _held(name: str, through: str) -> str:
    return f"{name}, through group {through}" if through else name


@dataclass(frozen=True)
class DirectoryRole:
    """A directory role an identity holds, itself or ``through`` a group it is a
    member of. A built-in role is classed by ``role_id``, its template ID, which
    is the same in every tenant; a custom role, which has no such ID, by the
    ``actions`` it allows. ``name`` is for reading. ``defined`` is whether the
    role's definition was returned: one that was not, and is not known by its ID,
    may allow anything."""

    role_id: str
    name: str
    scope: str = "/"
    actions: Optional[Tuple[str, ...]] = None
    through: str = ""
    defined: bool = True

    @property
    def text(self) -> str:
        whole = self.scope in ("", "/")
        name = self.name if whole else f"{self.name} on {self.scope}"
        return cut_words(_held(name, self.through))

    @property
    def privileged(self) -> bool:
        if self.actions is not None:
            return any(action.lower() in PRIVILEGED_DIRECTORY_ACTIONS for action in self.actions)
        role_id = self.role_id.lower()
        return (
            role_id in PRIVILEGED_DIRECTORY_ROLE_IDS
            or role_id in SYNCHRONISATION_DIRECTORY_ROLE_IDS
        )

    @property
    def known(self) -> bool:
        """Whether what the role allows is known: it is privileged, or defined."""
        return self.defined or self.privileged


@dataclass(frozen=True)
class AzureRole:
    """An Azure role an identity holds over ``scope``, itself or ``through`` a
    group. It is classed by the ``actions`` its definition allows, built-in or
    custom, and by ``role_id``, the GUID of its definition, when the definition
    was not returned (``defined`` is then False); ``name`` is for reading."""

    role_id: str
    name: str
    scope: str
    actions: Optional[Tuple[str, ...]] = None
    through: str = ""
    defined: bool = True

    @property
    def text(self) -> str:
        return cut_words(_held(f"{self.name or self.role_id} on {self.scope}", self.through))

    @property
    def controls(self) -> bool:
        """Whether the role controls what it is assigned over, whatever the scope."""
        if self.role_id.lower() in BROAD_AZURE_ROLE_IDS:
            return True
        return any(_CONTROLS.fullmatch(action.strip()) for action in self.actions or ())

    @property
    def broad(self) -> bool:
        """Whether the role gives control of a whole subscription or more."""
        scope = self.scope.rstrip("/")
        wide = (
            not scope
            or bool(_SUBSCRIPTION_SCOPE.fullmatch(scope))
            or scope.lower().startswith(_MANAGEMENT_GROUP_SCOPE)
        )
        return wide and self.controls

    @property
    def known(self) -> bool:
        """Whether what the role allows is known: it controls, or is defined."""
        return self.defined or self.controls


def privilege_fields(
    permissions: Sequence[Permission],
    directory_roles: Optional[Sequence[DirectoryRole]],
    azure_roles: Optional[Sequence[AzureRole]],
    requested_only: bool = False,
    whole: bool = True,
) -> Dict[str, Any]:
    """What an identity may do and how far that reaches. "High privilege" is a
    permission that changes or administers, a privileged directory role, or an
    Azure role that controls a subscription or more; roles are classed by ID and
    by what their definitions allow, never by name. "Broad read" is an
    application permission that reads for the whole tenant. ``None`` for either
    kind of role is roles that could not be read, and ``whole`` False is roles
    read only in part (some subscriptions, or a group whose members were not
    returned): unless something found is high, the identity then says "Not
    reported", since what it holds is not known. The same holds for a role or a
    permission whose definition was not returned. An app registration holds no
    roles and is asked only what it requests."""
    reasons = [permission.text for permission in permissions if permission.high]
    # A role whose text is left out gives an empty reason, never a label alone.
    reasons += [
        role.text and f"Directory role: {role.text}"
        for role in directory_roles or ()
        if role.privileged
    ]
    reasons += [
        role.text and f"Azure role: {role.text}" for role in azure_roles or () if role.broad
    ]
    fields: Dict[str, Any] = {"identity_permission_count": len(permissions)}
    if permissions:
        fields["identity_permissions"] = bounded([permission.text for permission in permissions])
    if directory_roles:
        fields["entra_directory_roles"] = bounded([role.text for role in directory_roles])
    if azure_roles:
        fields["entra_azure_roles"] = bounded([role.text for role in azure_roles])
    unread = any(permission.counted and not permission.defined for permission in permissions)
    if not requested_only:
        unread = (
            unread
            or not whole
            or directory_roles is None
            or azure_roles is None
            or not all(role.known for role in directory_roles)
            or not all(role.known for role in azure_roles)
        )
    if reasons:
        fields["identity_privilege"] = (
            HIGH_PRIVILEGE_REQUESTED if requested_only else HIGH_PRIVILEGE
        )
        fields["identity_high_privilege"] = reasons_shown(reasons)
    elif unread:
        fields["identity_privilege"] = NOT_REPORTED
    elif any(permission.broad_read for permission in permissions):
        fields["identity_privilege"] = BROAD_READ_REQUESTED if requested_only else BROAD_READ
    else:
        holds = bool(permissions or directory_roles or azure_roles)
        fields["identity_privilege"] = STANDARD if holds else NO_PERMISSIONS
    return fields


# --- Conditional Access and sign-in ------------------------------------------


ALL_SERVICE_PRINCIPALS = "ServicePrincipalsInMyTenant"


def _named(holder: Mapping[str, Any], key: str) -> List[str]:
    return texts_of(holder.get(key))


def policy_workloads(policy: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The client applications a policy is scoped to, which is how Conditional
    Access names workload identities, or None when it names none. A policy scoped
    to users and the applications they sign in to governs those users, not the
    service principals of the applications."""
    conditions: object = policy.get("conditions")
    clients: object = conditions.get("clientApplications") if is_json_object(conditions) else None
    if not is_json_object(clients) or not _named(clients, "includeServicePrincipals"):
        return None
    return clients


def _policy_covers(policy: Mapping[str, Any], principal_id: str) -> Optional[bool]:
    """Whether ``policy`` is scoped to the service principal; None when a filter
    on attributes the source does not read decides it."""
    clients = policy_workloads(policy)
    if clients is None or principal_id in _named(clients, "excludeServicePrincipals"):
        return False
    included = _named(clients, "includeServicePrincipals")
    if ALL_SERVICE_PRINCIPALS not in included and principal_id not in included:
        return False
    return None if is_json_object(clients.get("servicePrincipalFilter")) else True


def conditional_access_fields(
    principal_id: str, policies: Optional[Sequence[Mapping[str, Any]]], in_scope: bool = True
) -> Dict[str, Any]:
    """Whether a Conditional Access policy that is switched on is scoped to the
    service principal as a workload identity, by its object ID or as one of all
    the tenant's. ``in_scope`` is whether such a policy can apply at all: only to
    a single-tenant application registered in this tenant."""
    if not in_scope:
        return {"entra_conditional_access": NOT_APPLICABLE}
    if policies is None:
        return {"entra_conditional_access": NOT_REPORTED}
    live = {"enabled": COVERED, "enabledForReportingButNotEnforced": REPORT_ONLY}
    found: Dict[str, List[str]] = {COVERED: [], REPORT_ONLY: [], NOT_REPORTED: []}
    for policy in policies:
        standing = live.get(text_of(policy.get("state")))
        covers = _policy_covers(policy, principal_id)
        if standing is None or covers is False:
            continue
        # Named as its node is: by its ID when its name is one word too long.
        # A policy without a name is left out of the names, as it always was.
        shown = text_of(policy.get("displayName"))
        found[standing if covers else NOT_REPORTED].append(
            name_of(policy.get("displayName")) or (text_of(policy.get("id")) if shown else "")
        )
    status = next((key for key in (COVERED, NOT_REPORTED, REPORT_ONLY) if found[key]), NO_POLICY)
    fields: Dict[str, Any] = {"entra_conditional_access": status}
    names = bounded([*found[COVERED], *found[REPORT_ONLY]])
    if names:
        fields["entra_conditional_access_policies"] = names
    return fields


def sign_in_fields(
    app_id: str, sign_ins: Optional[Mapping[str, Mapping[str, Any]]], now: datetime
) -> Dict[str, Any]:
    """When the application last signed in, by any flow, and whether that is recent."""
    if sign_ins is None:
        return {"identity_activity": NOT_REPORTED}
    record = sign_ins.get(app_id)
    last: object = record.get("lastSignInActivity") if record else None
    moment = moment_of(last.get("lastSignInDateTime")) if is_json_object(last) else None
    return activity_fields(moment, now)


# --- Whose it is -------------------------------------------------------------


def home_tenant(principal: Mapping[str, Any], tenant_id: str) -> str:
    """Whether the application behind a service principal is this tenant's, Microsoft's
    or another organisation's. A managed identity belongs to the tenant it is in."""
    owner = text_of(principal.get("appOwnerOrganizationId")).lower()
    if not owner or owner == tenant_id.lower():
        return THIS_TENANT
    return MICROSOFT if owner in MICROSOFT_TENANT_IDS else ANOTHER_TENANT


def managed_identity_fields(principal: Mapping[str, Any]) -> Dict[str, Any]:
    """Which Azure resource a managed identity is the identity of, as its
    alternative names give it, and whether it was assigned by hand."""
    names = [text_of(name) for name in texts_of(principal.get("alternativeNames"))]
    resource = next((name for name in names if name.lower().startswith("/subscriptions/")), "")
    explicit = any(name.lower() == "isexplicit=true" for name in names)
    fields: Dict[str, Any] = {"identity_kind": USER_ASSIGNED if explicit else SYSTEM_ASSIGNED}
    if resource:
        fields["entra_azure_resource_id"] = resource
    return fields


def tags_of(record: Mapping[str, Any]) -> List[str]:
    """The tags an application or a service principal carries."""
    return texts_of(record.get("tags"))
