# 0047. Read Microsoft Entra ID identity and access as metadata

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

The model shows what an application runs on and what it is built from. It does
not show what the application signs in as, who answers for that identity, when
its secret lapses or what it may do. A security architect answers those in the
Entra portal, one application at a time, with no line to the portfolio.

Microsoft Graph holds the answers for Azure and for every product that signs in
through Entra ID. It also returns, with every secret of an application, a
three-character hint of its value and the label its author gave it, and with
every owner an address. A reader that copies what it is given would carry them
into Bronze, the catalogue and Ardoq.

Graph names the next page of a listing by a whole URL and is signed in to with
the process's Azure identity. The reader of declared sources (ADR 0041) pages
by number and signs in with a token from a setting, and it carries fields of
one record, where most of what matters here is worked out from several
listings together.

Some of what is wanted is not everyone's to read. Conditional Access needs a
permission of its own, and sign-in activity needs a premium licence and exists
only in Graph's beta version.

## Decision

1. A source `EntraID`, behind `connector.entra_id.enabled`, off by default, is
   a connector of its own (`src/ardoq_sync/connectors/entra.py`), described in
   the source descriptor (ADR 0040) with a new workspace role, `identity`
   (`IDENTITY_ARDOQ_WORKSPACE_ID`, "Identity and Access"). The identity sources
   of the other clouds will share the workspace.
2. It reads, from Microsoft Graph v1.0: the organisation; applications with
   their owners; service principals with their app role assignments and, in a
   second listing, their owners (Graph expands one relation in a request);
   delegated permission grants; Conditional Access policies; directory role
   definitions and assignments, and the members of each group that holds a
   role. From Azure Resource Manager it reads the role assignments of service
   principals and groups, by an Azure Resource Graph query scoped to the
   tenant's root management group and by a listing at that group, and the
   definitions of built-in and custom roles with what they allow. Every
   request is a read.
3. Only named properties are selected. Of a credential, its kind, key ID and
   end date are kept, the key ID only when it is a GUID. The hint, the label, the thumbprint and the value are
   never kept: Graph cannot be asked to leave the hint out, so it is dropped
   where the answer is parsed. Of an owner the display name and the count are
   kept, no address and no ID.
4. The token is asked of the process's Azure credential for
   `<address>/.default`, sent in the header of each request and never set on
   the session. The address defaults to `https://graph.microsoft.com`, may be
   set to a national cloud's by `ENTRA_GRAPH_BASE_URL` and passes
   `validate_url`. Redirects are refused. A next link is followed only when it
   starts with that address and was not followed before. A listing stops at
   2,000 pages or 500,000 records.
5. The organisation, the applications, the service principals, their owners
   and the delegated grants are read whole or the source fails for the run.
   Conditional Access, directory roles, Azure roles and sign-in activity are
   optional: a first answer of 400, 403 or 404 is "not offered", logged once
   with the listing and the status, and the fields that depend on it say
   `Not reported` or are absent. Nothing is guessed. Azure Resource Manager is
   not required at all: a sign-in to it that fails, or a 401, is also "not
   offered". It is read only beside the global Graph address; a national
   cloud has its own Resource Manager, which is not configured, so no reader
   is built there. Any other failure of Azure Resource Manager, a 5xx, a
   request that could not be made or a Resource Graph answer that says it was
   cut short and names no next page, is one warning and Azure roles that are
   `Not reported`: part of an answer is never taken for the answer, and Azure
   never fails the source. A service principal
   that came without the app role assignments it was asked to expand is asked
   for them by itself, and only that listing failing fails the source.
6. Sign-in activity is read from
   `/beta/reports/servicePrincipalSignInActivities` only with
   `feature.entra_sign_in_activity.enabled`, off by default. The v1.0 address
   does not exist. With the flag off no request goes to the beta version.
7. The tree is the tenant; beneath it each app registration with its service
   principal beneath that; and beneath the tenant the service principals of
   other organisations, managed identities, protected APIs and Conditional
   Access policies. An identity connects to each API it holds or requests a
   permission on, and a policy to each service principal it names, as a
   workload identity or as an application users sign in to. A service
   principal Microsoft owns is shown only when it holds a permission or a role
   or is such an API.
8. Each identity is stamped with what is acted on: `Owned` or `No owner`;
   `No credentials`, `Valid`, `Expires soon` (within 30 days) or `Expired`,
   with the next end date; `High privilege`, `Broad read`, `Standard` or
   `No permissions`, with the reasons; `Covered`, `Report only` or `No
   Conditional Access policy`; `Active`, `Unused` (no sign-in for 90 days) or
   `No sign-in recorded`. No field holds a number that changes with the day.
   What was not read is not said to be absent: owners that were not returned
   say `Not reported`, and so does privilege whenever what the identity holds
   is not wholly known and nothing found is high (decision 14).
9. High privilege is one of three things, and a role is classed by ID and by
   what its definition allows, never by its name.
   - A permission granted to the application itself or for all users that
     changes, creates, removes, sends, takes out in bulk, administers or acts
     as the signed-in user. What a permission does is the second part of a
     dotted value (`User.ReadWrite.All`, `Directory.Write.Restricted`,
     `User.DeleteRestore.All`, `Application.ReadUpdate.All`,
     `User.Invite.All`, `Group.Create`, `Mail.Send.Shared`); the first part is
     what it is held on, whose name may hold a verb and is not judged
     (`RoleManagement.Read.All` reads). A value with no dot, as APIs other
     than Microsoft Graph have, is all action (`user_impersonation`,
     `access_as_user`, `Admin`, `full_access_as_app`).
   - A directory role: built-in, one of the 38 Microsoft marks as privileged
     or one of the two directory synchronisation runs as, by role template
     ID; custom, one that allows an action Microsoft marks as privileged. A
     custom role's template ID is its author's to choose and classes nothing.
   - An Azure role at the root, a management group or a subscription whose
     definition, built-in or custom, allows everything (`*`), every write, or
     the granting of roles (`Microsoft.Authorization/*`, a write to role
     assignments or definitions, `elevateAccess`). Owner, Contributor, User
     Access Administrator and Role Based Access Control Administrator are
     also known by the GUID of their definition, for when it is not returned.

   An application permission that reads (`Mail.Read`, `Files.Read.All`,
   `Directory.Read.All`) reads for the whole tenant with no user to bound
   it. It is not high and not standard: it says `Broad read`. A delegated
   read is bounded by the user and is standard, as is a permission to what
   is selected (`Sites.Selected`). An app registration that only requests
   says `High privilege requested` or `Broad read requested`. A grant for
   one user is listed and not counted.
10. A managed identity is Azure's to own and renew: its ownership and
    Conditional Access say `Not applicable` and its credentials
    `Managed by Azure`. It carries whether it is system or user assigned and
    the Azure resource ID its alternative names hold.
11. The dog-tag is read from the `tags` of an app registration or a service
    principal, as `dog-tag-apm12345`, the form a Terraform workspace's tags and
    a Jira label use. A service principal with none takes its registration's.
12. The default registries name seven component types and a field for every
    key the connector writes. The use case catalogue gains the reports
    "Expiring Application Credentials", "Ownerless Applications" and "High
    Privilege Applications", the viewpoint "Application Identity and Access",
    three charts on the security dashboard and two alerts, under a use case of
    their own, "Application Identity and Access Governance".
13. All of that belongs to the feature and is kept in one module,
    `src/ardoq_sync/entra_attributes.py`. The source is switched on like a
    ServiceNow product, by `connector.entra_id.enabled`: with the flag off the
    blueprint and the readiness audit name none of the types, fields, reports,
    use case, viewpoint, alerts or charts, and the sync neither writes nor
    empties an `Entra_*` field, so a field of that name a workspace keeps by
    hand is left alone (`src/ardoq_sync/sync/gated_defaults.py`).

14. Privilege says `Not reported`, unless something found is high, when:
    - a role listing was refused;
    - Azure roles were read only in part. Resource Graph answers 200 with the
      assignments its caller may see and says nothing of the rest, so the
      read is whole only when the identity may also list the assignments at
      the tenant's root management group, whose ID is the tenant's. With
      Reader on one subscription it may not: the roles it found are listed, a
      controlling one among them is high, and every other service principal
      may hold Owner where the read could not look;
    - a group holds a role and its members could not be listed, since any
      identity may then hold the role through it;
    - a role's definition was not returned and its ID is not a known one;
    - a permission's ID is not one its resource defines.
15. A role a group holds is held by the service principals in the group,
    nested groups included, and is listed on each as held "through group"
    with the group's ID. Assignments made eligible in Privileged Identity
    Management are not read. A workload identity cannot activate one: Azure
    refuses an eligible assignment to an application, a service principal or
    a managed identity, and an eligible directory role or group membership
    is activated by a person. An assignment someone made active, for a time
    or for good, is an assignment like any other and is read.
16. Conditional Access covers a service principal only as a workload
    identity: a policy whose `conditions.clientApplications` names it in
    `includeServicePrincipals`, by object ID or as
    `ServicePrincipalsInMyTenant`, and not in `excludeServicePrincipals`. A
    policy for users, even one for all users of all applications, governs the
    people who sign in to the application and never the application's own
    sign-in, so it is not cover. A policy narrowed by a filter on custom
    security attributes, which are not read, gives `Not reported`. Microsoft
    applies such policies only to single-tenant applications registered in
    the tenant: any other service principal says `Not applicable`. A policy's
    own node says which kind it is: "All service principals of this tenant",
    "Selected service principals", "Users of all applications" or "Users of
    selected applications".

## Consequences

- The engine's identity needs application permissions of Microsoft Graph,
  with admin consent: `Application.Read.All`, `Directory.Read.All` and
  `Policy.Read.All`, and `AuditLog.Read.All` for the sign-in flag. They are
  read permissions, and `Directory.Read.All` is a wide one: it is the least
  the delegated grants listing takes.
- Consent can arrive in steps. Without `Policy.Read.All` the source runs and
  Conditional Access says `Not reported`.
- A secret, a hint or an address cannot reach a node: the code that walks a
  credential reads three named properties and has no path that copies the
  rest, and a test holds a fake hint that must reach nothing.
- The link from a managed identity to its Azure resource, and from an identity
  to its application in another workspace, is a field to join on, not a
  reference in Ardoq. A reference between workspaces needs a dedicated
  reference type and its reconciler, and is left to a later record.
- Azure roles are read from the global Azure Resource Manager only. In a
  national cloud they are not read, and a service principal with nothing
  high among what was read says `Not reported` for its privilege.
- Sign-in activity depends on a beta endpoint, which Microsoft may change. It
  is behind its own flag for that reason. On a tenant without a premium
  licence the report was seen to answer 200 with an empty list, to a user and
  to the sync's service principal alike. An empty report says nothing of any
  identity, so it gives `Not reported` and one warning.
- For permissions, "high privilege" is a rule over what a value says it
  does, not Microsoft's judgement, and can name a permission that is harmless
  in its place. The reason is carried beside the status so that a reviewer
  sees why. A value that says nothing the rule knows (`Calls.Initiate.All`,
  `Sites.Selected`) is standard.
- Graph v1.0 does not return which directory roles and actions are
  privileged; only the beta version does. The 38 role template IDs and the 92
  actions it marked on 2026-12-19 are constants in
  `src/ardoq_sync/connectors/entra_roles.py`, to be reviewed when Microsoft
  adds a role. Microsoft marks neither Directory Synchronization Accounts nor
  On Premises Directory Sync Account; they are listed beside the 38.
- An identity with Reader on a subscription and no more sees the Azure roles
  of that subscription only, and every service principal with nothing high
  found says `Not reported` for its privilege. Reader on the tenant's root
  management group is what makes the read whole; without it the reports
  still name every identity found to be high.
- A tenant with no Workload Identities Premium licence cannot hold a
  Conditional Access policy for service principals, so every single-tenant
  service principal there says `No Conditional Access policy`. That is the
  fact, where the earlier reading of user policies said `Covered`.
- Users are not read, and of a group only the service principals in one that
  holds a role. This record is about what applications sign in as.
- Each group that holds a role costs one listing of its members.
- Service principals are listed twice in each run, and an identity with 20 or
  more owners or app role assignments costs one more request.

## Notes

- **2026-12-19.** ADR 0054 adds AWS IAM to the workspace and names the fields
  that mean the same for every identity source for no cloud. Eleven fields of
  this record are renamed: `Entra_Ownership`, `Entra_Credential_Count`,
  `Entra_Credentials`, `Entra_Credential_Expires`, `Entra_Credential_Status`,
  `Entra_Permission_Count`, `Entra_Permissions`, `Entra_Privilege`,
  `Entra_High_Privilege` and `Entra_Activity` take `Identity_` in place of
  `Entra_`, and `Entra_Last_Sign_In` becomes `Identity_Last_Used`. Their
  values and rules are unchanged. The decisions above stand.
- **2026-12-19.** Four more fields of this record are facts every cloud
  states and are renamed the same way: `Entra_Identity_Kind` is
  `Identity_Kind`, `Entra_Created` is `Identity_Created`,
  `Entra_Account_Enabled` is `Identity_Enabled` and
  `Entra_Expired_Credentials` is `Identity_Expired_Credentials`.
  `Identity_Kind` is one list for every cloud and is now written on every
  identity: `App registration`, `Service principal`,
  `Managed identity, system assigned` or `Managed identity, user assigned`,
  where a managed identity alone said `System assigned` or `User assigned`
  before. The other three keep their values and rules.
- **2026-12-19.** Three things change for Entra ID with ADR 0054, each because
  the same fault was found in more than one identity source. A refused listing
  of Conditional Access policies no longer removes the policies Ardoq holds,
  and no longer holds back the rest of the tenant: the source names the kind
  as unread, the sync puts the policies of its last whole read back in the
  tree, each with `Not read since <date>` in its description, and the tenant
  is pushed, published and linked as usual. Every list an identity carries (its credentials, permissions,
  roles, reasons and owners) now has an entry for each thing it lists, repeats
  included, so it agrees with the count beside it, and one cut at fifty ends
  with `... and N more`. With `feature.identity_hide_names.enabled` on, the
  flag every identity source shares, `Entra_Owners` is not written and the
  owners are still counted; it is off by default, and an owner is named as
  before.
- **2026-12-19.** ADR 0056 adds an Oracle Cloud identity source to the identity
  workspace. Its identities write the fifteen `Identity_*` fields with the
  values given here and no `Entra_*` field, so the report "Expiring Application
  Credentials" lists every cloud that is on, and use case UC-19 is wanted with
  any identity source on. With the Entra ID source off and another identity
  source on, the sync still owns those fifteen fields.
