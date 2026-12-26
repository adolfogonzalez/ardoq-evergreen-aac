"""Microsoft Entra ID as a source: the identities applications sign in with (ADR 0047).

Reads, through Microsoft Graph and as the process's own Azure identity, the
tenant's app registrations, its service principals and managed identities, who
owns each, when its credentials expire, the permissions and roles it holds and
the Conditional Access policies that cover it. Only metadata is read: a secret's
value is never requested, and its hint and label are dropped as it is parsed.

The tree is the tenant, under it each app registration with its service
principal, and beside them the enterprise applications of other organisations,
the managed identities, the APIs permissions are held on and the Conditional
Access policies. An identity names its application by a ``dog-tag-apm12345`` tag.
"""

import logging
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.config import Config
from ardoq_sync.connectors import entra_identity as identity
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.data_flows.rules import state_grants
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields, topic_dog_tags
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_ENTRA_ID, FF_FEATURE_ENTRA_SIGN_IN_ACTIVITY
from ardoq_sync.utils.identity_names import names_hidden
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.microsoft_paging import PagedReader, SignInError
from ardoq_sync.utils.security import (
    create_session_with_retries,
    quote_path_segment,
    sanitize_for_log,
    validate_url,
)

SOURCE = "EntraID"
DEFAULT_GRAPH_BASE_URL = "https://graph.microsoft.com"
# Azure Resource Manager of the global cloud. A national cloud has its own, which
# is not configured here, so Azure roles are read only beside the global Graph.
ARM_BASE_URL = "https://management.azure.com"
PAGE_SIZE = "100"
# An expanded relation holds at most this many objects; one that holds as many
# may have been cut short, so its whole listing is read.
EXPAND_LIMIT = 20

TENANT_TYPE = "EntraTenant"
APPLICATION_TYPE = "EntraApplication"
SERVICE_PRINCIPAL_TYPE = "EntraServicePrincipal"
MANAGED_IDENTITY_TYPE = "EntraManagedIdentity"
API_TYPE = "EntraApi"
POLICY_TYPE = "EntraConditionalAccessPolicy"

_OWNERS = "owners($select=id,displayName)"
_APPLICATION_FIELDS = (
    "id,appId,displayName,createdDateTime,signInAudience,tags,"
    "passwordCredentials,keyCredentials,requiredResourceAccess"
)
_PRINCIPAL_FIELDS = (
    "id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,accountEnabled,"
    "tags,alternativeNames,passwordCredentials,keyCredentials,appRoles,oauth2PermissionScopes"
)
_RESOURCE_GRAPH = "/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01"
_ROLE_DEFINITIONS = "/providers/Microsoft.Authorization/roleDefinitions"
_ROLE_ASSIGNMENTS = "/providers/Microsoft.Authorization/roleAssignments"
_MANAGEMENT_GROUPS = "/providers/Microsoft.Management/managementGroups"
_ARM_VERSION = "2022-04-01"
_AUTHORIZATION = "authorizationresources | where type =~ 'microsoft.authorization/"
_ROLE_ASSIGNMENT_QUERY = (
    f"{_AUTHORIZATION}roleassignments' "
    "| where properties.principalType !~ 'User' "
    "| project id, principalId = tostring(properties.principalId), "
    "principalType = tostring(properties.principalType), "
    "roleDefinitionId = tostring(properties.roleDefinitionId), "
    "scope = tostring(properties.scope) "
    "| order by id asc"
)
_CUSTOM_ROLE_QUERY = (
    f"{_AUTHORIZATION}roledefinitions' "
    "| project id, roleName = tostring(properties.roleName), "
    "permissions = properties.permissions | order by id asc"
)
_GROUP = "#microsoft.graph.group"
_SERVICE_PRINCIPAL = "#microsoft.graph.servicePrincipal"
# The application behind a service principal signs in users of this tenant only.
_SINGLE_TENANT = "AzureADMyOrg"

DirectoryRoles = Dict[str, List[identity.DirectoryRole]]
AzureRoles = Dict[str, List[identity.AzureRole]]


def _role_key(role_definition_id: str) -> str:
    """The GUID a role definition's ID ends in, which names it in every scope."""
    return role_definition_id.rstrip("/").rsplit("/", 1)[-1].lower()


def _allowed(permissions: object, key: str) -> Tuple[str, ...]:
    """Every action the ``permissions`` of a role definition allow under ``key``."""
    return tuple(
        action
        for permission in identity.records_of(permissions)
        for action in identity.texts_of(permission.get(key))
    )


def _flat(assignment: Mapping[str, Any]) -> Mapping[str, Any]:
    """An Azure role assignment's properties: Resource Graph projects them, Azure
    Resource Manager nests them."""
    properties: object = assignment.get("properties")
    return properties if is_json_object(properties) else assignment


class EntraIdConnector(SourceConnector):
    """Connector for Microsoft Entra ID application identities via Microsoft Graph."""

    def __init__(
        self,
        graph: PagedReader,
        arm: Optional[PagedReader],
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
        session: Optional[Any] = None,
        credential: Any = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        super().__init__(source_name=SOURCE, flags=flags, session=session, settings=settings)
        # Conditional Access is listed where the permission allows it.
        self._state(optional_resource_types=frozenset({POLICY_TYPE}))
        self._graph = graph
        self._arm = arm
        self._credential = credential
        self._clock = clock
        self._members: Dict[str, Optional[List[str]]] = {}

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_ENTRA_ID, default=False):
            return None
        if not active.identity_ardoq_workspace_id:
            return None
        from azure.identity import DefaultAzureCredential

        base_url = validate_url(
            active.entra_graph_base_url or DEFAULT_GRAPH_BASE_URL,
            "ENTRA_GRAPH_BASE_URL",
            allow_query=False,
        ).rstrip("/")
        credential = DefaultAzureCredential()
        http_session = session or create_session_with_retries()
        log = logging.getLogger(f"{__name__}.EntraIdConnector")

        def token_for(resource: str) -> Callable[[], str]:
            return lambda: str(credential.get_token(f"{resource}/.default").token)

        graph = PagedReader(http_session, base_url, token_for(base_url), log)
        arm: Optional[PagedReader] = None
        if base_url == DEFAULT_GRAPH_BASE_URL:
            arm = PagedReader(
                http_session, ARM_BASE_URL, token_for(ARM_BASE_URL), log, required=False
            )
        else:
            log.info("EntraID reads a national cloud; Azure roles are not reported there.")
        return cls(graph, arm, flags, settings, http_session, credential)

    def close(self) -> None:
        close_fn = getattr(self._credential, "close", None)
        try:
            if callable(close_fn):
                close_fn()
        finally:
            super().close()

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.identity_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        """Entra ID is synced as a model tree; the flat catalog path is unused."""
        return []

    # --- Reading -----------------------------------------------------------

    def _whole(
        self, record: Dict[str, Any], relation: str, collection: str, what: str
    ) -> Optional[List[Dict[str, Any]]]:
        """``record``'s expanded ``relation``, read again in full when the expansion
        may have been cut short; None when the record came without the relation it
        was asked to expand, which is not the same as an empty one."""
        if not is_json_array(record.get(relation)):
            return None
        held = identity.records_of(record.get(relation))
        if len(held) < EXPAND_LIMIT:
            return held
        object_id = quote_path_segment(identity.text_of(record.get("id")), f"{what} ID")
        params = {"$select": "id,displayName"} if relation == "owners" else None
        return self._graph.listing(f"/v1.0/{collection}/{object_id}/{relation}", what, params)

    def _applications(self) -> List[Dict[str, Any]]:
        applications = self._graph.listing(
            "/v1.0/applications",
            "app registrations",
            {"$select": _APPLICATION_FIELDS, "$expand": _OWNERS, "$top": PAGE_SIZE},
        )
        for application in applications:
            application["owners"] = self._whole(
                application, "owners", "applications", "app registration owners"
            )
        return applications

    def _service_principals(self) -> List[Dict[str, Any]]:
        principals = self._graph.listing(
            "/v1.0/servicePrincipals",
            "service principals",
            {"$select": _PRINCIPAL_FIELDS, "$expand": "appRoleAssignments", "$top": PAGE_SIZE},
        )
        for principal in principals:
            assignments = self._whole(
                principal, "appRoleAssignments", "servicePrincipals", "app role assignments"
            )
            if assignments is None:
                # Graph left the relation out of this one record. What an identity
                # may do is what the source is read for, so it is asked for again
                # by itself, and only that failing fails the read.
                object_id = quote_path_segment(
                    identity.text_of(principal.get("id")), "service principal ID"
                )
                assignments = self._graph.listing(
                    f"/v1.0/servicePrincipals/{object_id}/appRoleAssignments",
                    "app role assignments",
                )
            principal["appRoleAssignments"] = assignments
        # Graph expands one relation in a request, so owners are a listing of their own.
        owned = self._graph.listing(
            "/v1.0/servicePrincipals",
            "service principal owners",
            {"$select": "id", "$expand": _OWNERS, "$top": PAGE_SIZE},
        )
        owners = {
            identity.text_of(record.get("id")): self._whole(
                record, "owners", "servicePrincipals", "service principal owners"
            )
            for record in owned
        }
        for principal in principals:
            # A principal the owners listing left out has owners that are not known.
            principal["owners"] = owners.get(identity.text_of(principal.get("id")))
        return principals

    def _group_members(self, group_id: str) -> Optional[List[str]]:
        """The service principals in a group, nested ones included, by object ID;
        None when the group's members are not reported to this identity."""
        if group_id not in self._members:
            quoted = quote_path_segment(group_id, "group ID")
            members = self._graph.optional_listing(
                f"/v1.0/groups/{quoted}/transitiveMembers", "members of a group that holds a role"
            )
            self._members[group_id] = (
                None
                if members is None
                else [
                    identity.text_of(member.get("id"))
                    for member in members
                    if member.get("@odata.type") == _SERVICE_PRINCIPAL
                ]
            )
        return self._members[group_id]

    def _holders(self, principal_id: str, group: bool) -> Optional[List[Tuple[str, str]]]:
        """Who holds a role assigned to ``principal_id``, each with the group it is
        held through: the principal itself, or the members of the group it is.
        None when the group's members are not reported."""
        if not group:
            return [(principal_id, "")]
        members = self._group_members(principal_id) if principal_id else []
        return None if members is None else [(member, principal_id) for member in members]

    def _directory_roles(self) -> Tuple[Optional[DirectoryRoles], bool]:
        """The directory roles each principal holds, itself or through a group, or
        None when not reported; and whether every holder could be named. A
        built-in role is known by its template ID, the same in every tenant,
        which its own ID equals; a custom role by the actions it allows."""
        definitions = self._graph.optional_listing(
            "/v1.0/roleManagement/directory/roleDefinitions",
            "directory role definitions",
            {"$select": "id,displayName,templateId,isBuiltIn,rolePermissions"},
        )
        if definitions is None:
            return None, False
        assignments = self._graph.optional_listing(
            "/v1.0/roleManagement/directory/roleAssignments",
            "directory role assignments",
            {"$expand": "principal"},
        )
        if assignments is None:
            return None, False
        known = {identity.text_of(item.get("id")): item for item in definitions}
        held: DirectoryRoles = {}
        whole = True
        for assignment in assignments:
            role_id = identity.text_of(assignment.get("roleDefinitionId"))
            scope = identity.text_of(assignment.get("directoryScopeId")) or "/"
            definition = known.get(role_id)
            if definition is None:
                role = identity.DirectoryRole(role_id, role_id, scope, defined=False)
            elif definition.get("isBuiltIn") is False:
                # A custom role's template ID is whatever its author gave it.
                role = identity.DirectoryRole(
                    role_id,
                    identity.text_of(definition.get("displayName")) or role_id,
                    scope,
                    actions=_allowed(definition.get("rolePermissions"), "allowedResourceActions"),
                )
            else:
                role = identity.DirectoryRole(
                    identity.text_of(definition.get("templateId")) or role_id,
                    identity.text_of(definition.get("displayName")) or role_id,
                    scope,
                )
            principal: object = assignment.get("principal")
            group = is_json_object(principal) and principal.get("@odata.type") == _GROUP
            holders = self._holders(identity.text_of(assignment.get("principalId")), group)
            if holders is None:
                whole = False
                continue
            for holder, through in holders:
                held.setdefault(holder, []).append(replace(role, through=through))
        return held, whole

    def _sign_ins(self) -> Optional[Dict[str, Dict[str, Any]]]:
        """Each application's sign-in record by app ID. The report is a preview of
        Microsoft Graph, so it is read only when its own flag is on. A tenant
        without a premium licence is answered 200 with no record at all, so an
        empty report says nothing of any identity and is not reported."""
        if self._flags is None or not self._flags.is_enabled(
            FF_FEATURE_ENTRA_SIGN_IN_ACTIVITY, default=False
        ):
            return None
        records = self._graph.optional_listing(
            "/beta/reports/servicePrincipalSignInActivities", "service principal sign-in activity"
        )
        if records is None:
            return None
        if not records:
            self._log.warning(
                "EntraID: the sign-in report holds no record, as a tenant without a "
                "premium licence is answered; sign-in activity is not reported."
            )
            return None
        return {identity.text_of(record.get("appId")): record for record in records}

    def _azure_roles(self, tenant_id: str) -> Tuple[Optional[AzureRoles], bool]:
        """The Azure roles each service principal holds, itself or through a
        group, by principal ID; None when the identity may read none of it. The
        second is whether the read is the whole of it. Resource Graph answers
        with the assignments the identity may see and says nothing of the rest,
        so the read is whole only when the identity may also list the
        assignments at the tenant's root management group, which is to read
        them everywhere beneath it."""
        if self._arm is None:
            return None, False
        try:
            assignments = self._arm.query(
                _RESOURCE_GRAPH, "Azure role assignments", _ROLE_ASSIGNMENT_QUERY, [tenant_id]
            )
            if assignments is None:
                return None, False
            custom = self._arm.query(_RESOURCE_GRAPH, "Azure custom roles", _CUSTOM_ROLE_QUERY)
            if custom is None:
                return None, False
            built_in = self._arm.optional_listing(
                _ROLE_DEFINITIONS, "Azure role definitions", {"api-version": _ARM_VERSION}
            )
            if built_in is None:
                return None, False
            root = quote_path_segment(tenant_id, "tenant ID")
            above = self._arm.optional_listing(
                f"{_MANAGEMENT_GROUPS}/{root}{_ROLE_ASSIGNMENTS}",
                "Azure role assignments at the tenant root management group",
                {"api-version": _ARM_VERSION, "$filter": "atScope()"},
            )
        except SignInError:
            # The reader has said so once. Azure roles are beside the point of the
            # source: an identity that cannot sign in to Azure still reads Entra ID.
            return None, False
        except APIError as e:
            self._log.warning(
                "EntraID could not read Azure roles, which are not reported: %s",
                sanitize_for_log(e),
            )
            return None, False
        if above is None:
            self._log.warning(
                "EntraID read Azure roles only where its identity may; one that holds "
                "nothing high where it looked is not reported. Reader on the tenant "
                "root management group lets it read them all."
            )
        definitions: Dict[str, Tuple[str, Tuple[str, ...]]] = {}
        for definition in custom:
            definitions[_role_key(identity.text_of(definition.get("id")))] = (
                identity.text_of(definition.get("roleName")),
                _allowed(definition.get("permissions"), "actions"),
            )
        for definition in built_in:
            properties: object = definition.get("properties")
            if is_json_object(properties):
                definitions[identity.text_of(definition.get("name")).lower()] = (
                    identity.text_of(properties.get("roleName")),
                    _allowed(properties.get("permissions"), "actions"),
                )
        held: AzureRoles = {}
        whole = above is not None
        seen: Set[str] = set()
        for assignment in (*assignments, *(above or ())):
            assignment_id = identity.text_of(assignment.get("id")).lower()
            fields = _flat(assignment)
            kind = identity.text_of(fields.get("principalType")).lower()
            # The root listing repeats what Resource Graph gave when both see it.
            if kind == "user" or (assignment_id and assignment_id in seen):
                continue
            seen.add(assignment_id)
            key = _role_key(identity.text_of(fields.get("roleDefinitionId")))
            name, actions = definitions.get(key, ("", None))
            role = identity.AzureRole(
                key,
                name or key,
                identity.text_of(fields.get("scope")),
                actions=actions,
                defined=key in definitions,
            )
            holders = self._holders(identity.text_of(fields.get("principalId")), kind == "group")
            if holders is None:
                whole = False
                continue
            for holder, through in holders:
                held.setdefault(holder, []).append(replace(role, through=through))
        return held, whole

    # --- The tree ----------------------------------------------------------

    def fetch_resource_tree(self) -> List[ResourceNode]:
        """The tenant, its app registrations and service principals, the APIs they
        hold permissions on and the Conditional Access policies."""
        self._state(former_names={})
        organisations = self._graph.listing(
            "/v1.0/organization", "organisation", {"$select": "id,displayName"}
        )
        tenant_id = identity.text_of(organisations[0].get("id")) if organisations else ""
        if not tenant_id:
            raise APIError("EntraID returned no organisation to read.")
        applications = self._applications()
        principals = self._service_principals()
        grants = self._graph.listing("/v1.0/oauth2PermissionGrants", "delegated permission grants")
        policies = self._graph.optional_listing(
            "/v1.0/identity/conditionalAccess/policies", "Conditional Access policies"
        )
        # A listing that was refused says nothing of the policies Ardoq holds.
        self._state(unread_resource_types=frozenset({POLICY_TYPE} if policies is None else ()))
        directory_roles, directory_whole = self._directory_roles()
        azure_roles, azure_whole = self._azure_roles(tenant_id)
        builder = _TreeBuilder(
            tenant_id=tenant_id,
            tenant_name=identity.text_of(organisations[0].get("displayName")) or tenant_id,
            applications=applications,
            principals=principals,
            grants=grants,
            directory_roles=directory_roles,
            azure_roles=azure_roles,
            roles_whole=directory_whole and azure_whole,
            policies=policies,
            sign_ins=self._sign_ins(),
            now=self._clock(),
            hide_names=names_hidden(self._flags),
        )
        nodes = builder.nodes()
        self._state(former_names=builder.names_before)
        self._log.info(
            "EntraID: read %d app registrations and %d service principals; built %d nodes.",
            len(applications),
            len(principals),
            len(nodes),
        )
        return nodes


def node_id(kind: str, object_id: str) -> str:
    return f"entraid-{kind}-{object_id}"


def _owners_of(record: Mapping[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """The owners read for ``record``, or None when none were returned for it."""
    owners: object = record.get("owners")
    return identity.records_of(owners) if is_json_array(owners) else None


class _TreeBuilder:
    """Turns what one read returned into nodes; makes no request."""

    def __init__(
        self,
        tenant_id: str,
        tenant_name: str,
        applications: Sequence[Dict[str, Any]],
        principals: Sequence[Dict[str, Any]],
        grants: Sequence[Mapping[str, Any]],
        directory_roles: Optional[DirectoryRoles],
        azure_roles: Optional[AzureRoles],
        policies: Optional[Sequence[Mapping[str, Any]]],
        sign_ins: Optional[Mapping[str, Mapping[str, Any]]],
        now: datetime,
        roles_whole: bool = True,
        hide_names: bool = False,
    ) -> None:
        # Whether the estate holds no person's name: an owner is a person.
        self.hide_names = hide_names
        # By node ID, the name a release that cut inside a word gave a node
        # whose name differs now (ADR 0068).
        self.names_before: Dict[str, str] = {}
        self.tenant_id = tenant_id
        self.tenant_name = tenant_name
        self.applications = sorted(applications, key=lambda a: identity.text_of(a.get("id")))
        self.principals = sorted(principals, key=lambda p: identity.text_of(p.get("id")))
        self.directory_roles = directory_roles
        self.azure_roles = azure_roles
        # False when either kind of role was read only in part.
        self.roles_whole = roles_whole
        self.policies = policies
        self.sign_ins = sign_ins
        self.now = now
        self.resources = identity.Resources.of(self.principals)
        self.tenant_node = node_id("tenant", tenant_id)
        self._grants: Dict[str, List[Mapping[str, Any]]] = {}
        for grant in grants:
            self._grants.setdefault(identity.text_of(grant.get("clientId")), []).append(grant)
        self._application_nodes = {
            identity.text_of(a.get("appId")): node_id("application", identity.text_of(a.get("id")))
            for a in self.applications
            if identity.text_of(a.get("id"))
        }
        self._application_tags = {
            identity.text_of(a.get("appId")): identity.tags_of(a) for a in self.applications
        }
        self._audiences = {
            identity.text_of(a.get("appId")): identity.text_of(a.get("signInAudience"))
            for a in self.applications
        }

    def _owner_fields(self, record: Mapping[str, Any]) -> Dict[str, Any]:
        """How many owners ``record`` has and who they are; their names are left
        out for an estate that holds no person's name."""
        fields = identity.owner_fields(_owners_of(record))
        if self.hide_names:
            fields.pop("entra_owners", None)
        return fields

    def _roles(
        self, principal_id: str
    ) -> Tuple[Optional[List[identity.DirectoryRole]], Optional[List[identity.AzureRole]]]:
        directory = (
            None if self.directory_roles is None else self.directory_roles.get(principal_id, [])
        )
        azure = None if self.azure_roles is None else self.azure_roles.get(principal_id, [])
        return directory, azure

    def _kept(
        self, principal: Mapping[str, Any], permissions: Sequence[identity.Permission]
    ) -> bool:
        """Whether a service principal is an identity to show. Microsoft's own
        applications are in every tenant; one is shown only when it holds something."""
        if identity.home_tenant(principal, self.tenant_id) != identity.MICROSOFT:
            return True
        directory, azure = self._roles(identity.text_of(principal.get("id")))
        return bool(permissions or directory or azure)

    def _stamp_tag(self, extra: Dict[str, Any], tags: Sequence[str]) -> None:
        stamp_dog_tag_fields(extra, {"dog-tag": topic_dog_tags(tags)})

    def _name(self, kind: str, object_id: str, record: Mapping[str, Any], app_id: str = "") -> str:
        """The name of the node of ``record``: its display name, cut between
        two words (ADR 0068), else its application ID, else its own ID. What
        an earlier release named it is kept for the rename in place."""
        by_id = app_id or object_id
        return identity.named(
            self.names_before,
            node_id(kind, object_id),
            identity.name_of(record.get("displayName")) or by_id,
            identity.text_of(record.get("displayName")) or by_id,
        )

    def _application_node(
        self, application: Mapping[str, Any], requested: Sequence[identity.Permission]
    ) -> ResourceNode:
        object_id = identity.text_of(application.get("id"))
        app_id = identity.text_of(application.get("appId"))
        extra: Dict[str, Any] = {
            "entra_app_id": app_id,
            "identity_kind": identity.KIND_APPLICATION,
        }
        audience = identity.text_of(application.get("signInAudience"))
        if audience:
            extra["entra_sign_in_audience"] = audience
        created = identity.moment_of(application.get("createdDateTime"))
        if created is not None:
            extra["identity_created"] = created.date().isoformat()
        extra.update(self._owner_fields(application))
        extra.update(identity.credential_fields(application, self.now))
        extra.update(identity.privilege_fields(requested, None, None, requested_only=True))
        self._stamp_tag(extra, identity.tags_of(application))
        return ResourceNode(
            id=node_id("application", object_id),
            name=self._name("application", object_id, application, app_id),
            depth=1,
            source=SOURCE,
            parent_id=self.tenant_node,
            description="Entra ID app registration",
            resource_type=APPLICATION_TYPE,
            extra_fields=extra,
        )

    def _principal_node(
        self, principal: Mapping[str, Any], permissions: Sequence[identity.Permission]
    ) -> ResourceNode:
        object_id = identity.text_of(principal.get("id"))
        app_id = identity.text_of(principal.get("appId"))
        managed = principal.get("servicePrincipalType") == "ManagedIdentity"
        directory, azure = self._roles(object_id)
        extra: Dict[str, Any] = {
            "entra_app_id": app_id,
            "identity_kind": identity.KIND_SERVICE_PRINCIPAL,
            "entra_service_principal_type": identity.text_of(principal.get("servicePrincipalType")),
            "entra_home_tenant": identity.home_tenant(principal, self.tenant_id),
        }
        enabled: object = principal.get("accountEnabled")
        if isinstance(enabled, bool):
            extra["identity_enabled"] = enabled
        extra.update(
            identity.privilege_fields(permissions, directory, azure, whole=self.roles_whole)
        )
        if managed:
            # Azure owns a managed identity and rotates its certificate: it has no
            # owner to name, no credential to renew and no policy to sit behind.
            extra.update(identity.managed_identity_fields(principal))
            extra["identity_ownership"] = identity.NOT_APPLICABLE
            extra["identity_credential_status"] = identity.PLATFORM_MANAGED
            extra["entra_conditional_access"] = identity.NOT_APPLICABLE
        else:
            extra.update(self._owner_fields(principal))
            extra.update(identity.credential_fields(principal, self.now))
            # Conditional Access reaches a workload identity only when its
            # application is registered in this tenant, for this tenant alone.
            in_scope = self._audiences.get(app_id) == _SINGLE_TENANT
            extra.update(identity.conditional_access_fields(object_id, self.policies, in_scope))
        extra.update(identity.sign_in_fields(app_id, self.sign_ins, self.now))
        # A service principal that names no application takes its registration's tag.
        tags = identity.tags_of(principal)
        self._stamp_tag(
            extra, tags if topic_dog_tags(tags) else self._application_tags.get(app_id, [])
        )
        parent = self._application_nodes.get(app_id)
        return ResourceNode(
            id=node_id("principal", object_id),
            name=self._name("principal", object_id, principal, app_id),
            depth=2 if parent else 1,
            source=SOURCE,
            parent_id=parent or self.tenant_node,
            description="Entra ID managed identity" if managed else "Entra ID service principal",
            resource_type=MANAGED_IDENTITY_TYPE if managed else SERVICE_PRINCIPAL_TYPE,
            extra_fields=extra,
        )

    def _api_node(self, principal: Mapping[str, Any]) -> ResourceNode:
        object_id = identity.text_of(principal.get("id"))
        app_id = identity.text_of(principal.get("appId"))
        return ResourceNode(
            id=node_id("principal", object_id),
            name=self._name("principal", object_id, principal, app_id),
            depth=1,
            source=SOURCE,
            parent_id=self.tenant_node,
            description="An API that identities of this tenant hold permissions on",
            resource_type=API_TYPE,
            extra_fields={
                "entra_app_id": app_id,
                "entra_home_tenant": identity.home_tenant(principal, self.tenant_id),
            },
        )

    def _policy_node(
        self, policy: Mapping[str, Any], by_app_id: Mapping[str, str], shown: Set[str]
    ) -> ResourceNode:
        """A policy, with what it is scoped to. One scoped to client applications
        governs workload identities and is linked to the service principals it
        names; any other governs users signing in to the applications it names."""
        policy_id = identity.text_of(policy.get("id"))
        workloads = identity.policy_workloads(policy)
        if workloads is not None:
            named = identity.texts_of(workloads.get("includeServicePrincipals"))
            scope = (
                "All service principals of this tenant"
                if identity.ALL_SERVICE_PRINCIPALS in named
                else "Selected service principals"
            )
            linked = {node_id("principal", item) for item in named if item in shown}
        else:
            conditions: object = policy.get("conditions")
            applications: object = (
                conditions.get("applications") if is_json_object(conditions) else None
            )
            named = identity.texts_of(
                applications.get("includeApplications") if is_json_object(applications) else None
            )
            scope = (
                "Users of all applications"
                if "All" in named
                else "Users of selected applications"
                if named
                else "No applications"
            )
            linked = {by_app_id[app_id] for app_id in named if app_id in by_app_id}
        extra: Dict[str, Any] = {
            "entra_policy_state": identity.text_of(policy.get("state")),
            "entra_policy_scope": scope,
        }
        grant: object = policy.get("grantControls")
        controls: object = grant.get("builtInControls") if is_json_object(grant) else None
        listed = identity.bounded(identity.texts_of(controls))
        if listed:
            extra["entra_policy_controls"] = listed
        return ResourceNode(
            id=node_id("policy", policy_id),
            name=self._name("policy", policy_id, policy),
            depth=1,
            source=SOURCE,
            parent_id=self.tenant_node,
            description="Entra ID Conditional Access policy",
            resource_type=POLICY_TYPE,
            extra_fields=extra,
            connections=sorted(linked),
        )

    def nodes(self) -> List[ResourceNode]:
        """Every node, a parent before its children, in an order one read always gives."""
        granted = {
            identity.text_of(p.get("id")): identity.granted_permissions(
                p, self._grants.get(identity.text_of(p.get("id")), []), self.resources
            )
            for p in self.principals
            if identity.text_of(p.get("id"))
        }
        requested = {
            identity.text_of(a.get("id")): identity.requested_permissions(a, self.resources)
            for a in self.applications
            if identity.text_of(a.get("id"))
        }
        kept = [
            p
            for p in self.principals
            if identity.text_of(p.get("id")) in granted
            and self._kept(p, granted[identity.text_of(p.get("id"))])
        ]
        shown: Set[str] = {identity.text_of(p.get("id")) for p in kept}
        used: Set[str] = {
            permission.resource_id
            for permissions in (*(granted[i] for i in shown), *requested.values())
            for permission in permissions
            if permission.resource_id in self.resources.by_id
        }

        def links(permissions: Sequence[identity.Permission], own: str) -> List[str]:
            targets = {p.resource_id for p in permissions if p.resource_id in shown | used}
            return sorted(node_id("principal", target) for target in targets if target != own)

        nodes: List[ResourceNode] = [
            ResourceNode(
                id=self.tenant_node,
                name=self.tenant_name,
                depth=0,
                source=SOURCE,
                description="Microsoft Entra ID tenant (root)",
                resource_type=TENANT_TYPE,
            )
        ]
        for application in self.applications:
            object_id = identity.text_of(application.get("id"))
            if not object_id:
                continue
            node = self._application_node(application, requested[object_id])
            node.connections = links(requested[object_id], "")
            # What a registration asks for is no grant, and is not stated as
            # one: its service principal holds what was consented to.
            nodes.append(node)
        for principal in kept:
            object_id = identity.text_of(principal.get("id"))
            node = self._principal_node(principal, granted[object_id])
            node.connections = links(granted[object_id], object_id)
            state_grants(node.extra_fields, node.connections)
            nodes.append(node)
        for object_id in sorted(used - shown):
            nodes.append(self._api_node(self.resources.by_id[object_id]))
        by_app_id = {
            identity.text_of(p.get("appId")): node_id("principal", identity.text_of(p.get("id")))
            for p in kept
        }
        for policy in sorted(self.policies or (), key=lambda p: identity.text_of(p.get("id"))):
            if identity.text_of(policy.get("id")):
                nodes.append(self._policy_node(policy, by_app_id, shown))
        return nodes
