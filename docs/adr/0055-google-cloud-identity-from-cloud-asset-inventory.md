# 0055. Read Google Cloud identity from Cloud Asset Inventory

- **Status:** Accepted
- **Date:** 2026-12-19

## Context

ADR 0047 put what an application signs in as, in Microsoft Entra ID, on the
model: who owns the identity, when its credentials lapse and what it may do.
ADR 0054 did the same for AWS IAM and gave the facts every identity source
says alike one set of fields, `Identity_*`, with one list of values.
A workload in Google Cloud runs as a service account, and the same questions
were answered only in the Google Cloud console, one project at a time: which
accounts still hold the Editor role Google gave the default ones, which
user-managed keys nobody rotated, who may act as an account, and which
application an account belongs to.

The Google Cloud source already reads a project through Cloud Asset Inventory
as a service account with `roles/cloudasset.viewer`. On 2026-12-19 that reader
was asked, read-only, what else those two searches return, against a live
project:

- `SearchAllResources` returns every `iam.googleapis.com/ServiceAccount`, with
  its email, unique ID, description and state, and every user-managed
  `iam.googleapis.com/ServiceAccountKey`, with its algorithm, origin and the
  two dates of its validity. A key that never expires ends at
  `9999-12-31T23:59:59Z`. No key material is in the document. Keys Google
  manages are not returned.
- `SearchAllIamPolicies` returns every IAM policy set in the project, on the
  project itself and on each resource. With the query
  `policy.role.permissions:(...)` it also names, for each role a policy uses,
  the permissions of that role that matched: what a role allows is read
  without the IAM API. A suffix wildcard in that query is refused; whole words
  of a permission are accepted.
- The documents of a Compute Engine instance and a GKE node pool name the
  service account they run as, the Compute Engine default account by the word
  `default`.
- The reader may not list service accounts through the IAM API, read the
  project through Resource Manager or ask for its ancestry: each answered 403.
  None of them is needed.
- Policy Analyzer's activity reports, which say when a service account and a
  key last authenticated, answered 403: the API is not enabled in the project.
  Nothing was enabled for this record, so that read is built from Google's
  documentation and is not verified live.

The project had no folder and no organisation above it, so the searches above
a project are also built from the documentation.

## Decision

1. A source `GCPIdentity`, behind `connector.gcp_identity.enabled`, off by
   default, is a connector of its own
   (`src/ardoq_sync/connectors/gcp_identity.py`), described in the source
   descriptor (ADR 0040) in the `identity` workspace role the Entra ID source
   introduced (`IDENTITY_ARDOQ_WORKSPACE_ID`). It has no setting of its own:
   it is built from `GCP_SERVICE_ACCOUNT_JSON`, the credential of the Google
   Cloud source, and reads the project that credential names.
2. It reads through Cloud Asset Inventory only: one resource search for
   service accounts, their keys and the eight asset types that run as a
   service account; one policy search for the project; for each folder and
   the organisation the results name above the project, one policy search
   there limited to the policy set on it; and a permission search for the
   project and each of those. Every request is a read, pages are 500, and a
   search stops at 100,000 results.
3. The tree is the project, its service accounts by email, and each account's
   user-managed keys. An account of another project is a node when it holds a
   role on the project, on a folder above it or on the organisation, or any
   role on a service account of the project, or when a resource of the
   project runs as it: an outsider that reaches the project from above is
   then a component the reports show, not a name in a list. An account
   connects   to each account it may act as. Google's service agents are in every
   project, each with the role Google gives its service. An agent is known
   by its domain alone, one of the domains Google's service agent reference
   lists, each written out in the rule file, and never by the shape of its
   name or the beginning of its domain: Google reserves no project ID that
   starts `gcp-sa-`, so such a domain that is not listed may be anyone's
   project. An account the project's own search returned is the project's
   whatever it is called, and an account of any other domain is another
   project's, shown and classed by the roles it holds. An agent is left out only while every
   role it holds on the project or above is a service agent's role that is
   not high privilege and nothing lets it act as an account. One whose role
   grants access or acts as a service account is a node of kind
   `Service account, Google managed`, and one that may act as an account is listed, as an
   agent, among those who may: no high grant is hidden. A role
   above the project is known only when the policies above it were read. A
   run that could not read them, or read them short, builds no node from
   them and names accounts of other projects as a kind that was not read, so
   a refused search marks no component of Ardoq as gone; what a node says of
   such roles is then `Not reported`. What the required search itself
   returns short is named as a kind
   that was not read, through the `unread_resource_types` every source
   connector carries: service accounts and their keys when an account comes
   without the document that names it, keys when one names no account that
   was read, accounts of other projects when an account came without its
   document, when a resource did not say which account it runs as, when the
   policies above the project were not read or when no role could be
   classed. The aligner spares the components Ardoq holds of such
   a kind and the tree lacks (audit event `aligner.orphans.spared`): they are
   not marked, not counted by the breaker and not deleted, and for that run
   the canonical model and the links keep what they had.
4. A fact every identity source gives is written to the field they share
   (`src/ardoq_sync/identity_attributes.py`, ADR 0054) with the values they
   share: ownership, the count, list, expiry and standing of credentials, the
   count and list of what it holds, privilege with its reasons, when it was
   last used and activity. One report and one read model then speak for every
   cloud, and no Google Cloud identity carries a field named for another
   cloud. A `gcp_` attribute holds what Google Cloud alone says: the
   account's unique ID and kind, whether an account or a key is enabled, when
   a key was made and how many of an account's keys have lapsed, whether it
   is a default account that still holds Editor or Owner, the age, algorithm
   and origin of a key, who may act as the account, whom it may act as and
   what runs as it.
5. Privilege is that of the project read and of what is above it. Only a role
   held on a project, a folder or an organisation raises it; a role on one
   resource is listed. A role is classed by its ID, which Google assigns, and
   by what Cloud Asset reports its definition allows, never by its title.
   The rules are in one data file a reader can extend
   (`src/ardoq_sync/connectors/gcp_role_classes.json`). `High privilege` is:
   a role the file names with its reason (`roles/owner`, `roles/editor`,
   `roles/compute.osAdminLogin`, which is root on every instance in scope,
   and `roles/secretmanager.secretAccessor`, because a secret is a
   credential for something else); a predefined role whose ID, a version
   word such as `v1` left out, ends in `admin` or `owner`
   (`roles/compute.instanceAdmin.v1`, `roles/datastore.owner`); a role that
   holds a `setIamPolicy` permission; and a role that lets its holder act as
   a service account, make a key for one or set the policy of one. An
   account that may act as a high privilege account is high privilege too,
   through every step. `roles/viewer`, `roles/iam.securityReviewer` and
   `roles/cloudasset.viewer` are `Broad read`. Every other predefined role
   is `Standard`, which asserts only that none of these rules matched; it is
   not a statement that the role is harmless.

   A custom role is its author's to name, so it is classed by its
   permissions alone, from a second search restricted to the custom roles in
   use (at most twenty for each scope): one that grants access or acts as an
   account is high, one that writes to three services or more is high, the
   vocabulary having no broad write, and one that only reads or writes
   narrowly is `Standard`. Cloud Asset leaves out a role whose definition
   the reader may not get (`iam.roles.get`), so a custom role the search
   does not return was not read: its holder says `Not reported` unless it is
   high otherwise, and who may act as an account is then not counted. A
   role with more matching permissions than are read is taken to grant
   access and to act as an account.

   A grant to members this source does not read is never passed over. A
   group, the holders of a basic role on another project (`projectOwner:`,
   `projectEditor:`, `projectViewer:`) and a member of a kind this source
   does not know may each include any service account: where they hold a
   higher class of role, or may act as a high privilege account, an account
   with nothing high of its own says `Not reported`. The holders of a basic
   role on the project read are those its policy names. Where everyone
   (`allUsers`, `allAuthenticatedUsers`) may act as a high privilege
   account, every account is `High privilege` and says which account it may
   act as; the account anyone may act as says so among its reasons
   (`Anyone may act as this account`), whatever its own level, and the
   report shows that column. The level and the list of whom an account may
   act as never disagree.
6. What was not read is never reported as none, and never as a clean answer.
   When a folder or the organisation may not be searched, when the search of
   an organisation returns no policy for the organisation itself, when the
   permission search is refused or explains nothing for `roles/owner` where
   it is in use, or when members that are not read hold a higher class of
   role on the project or above, an account with nothing high among what
   was found says `Not reported`. The two project searches
   are required and fail the source; a search above the project or a
   permission search that answers 400, 403 or 404 is one warning, and any
   other failure of it fails the source. The same holds of every other fact:
   - A count is written only when what it counts was read whole, and a list
     that a refused read may have added to ends in `More may exist: Not
     reported`: the roles an account holds and who may act as it when the
     roles above the project were not read, who may act as it and whom it may
     act as when the permission search was refused, a custom role was not
     read or members that are not read may act as an account, what runs as it when a resource did not say which account it
     runs as.
   - A list longer than fifty entries ends in `... and N more`, and a value
     that repeats is kept each time, so a list and its count agree or the
     list says why not. It is the bound the Entra ID source's lists have.
   - A key whose expiry is missing or cannot be read says `Not reported`, not
     `Valid`; only the date Cloud Asset writes for a key that never lapses
     means never. A key or an account whose document was not returned is not
     said to be enabled. A key no account could be given may be any
     account's: no account then says it holds no key or counts its keys, and
     the standing and the age of its keys say `Not reported` unless the keys
     that were placed already show the worst there is to show (a key lapsed
     or about to, a key past rotation).
   - A default account is said to hold neither Editor nor Owner only when the
     roles above the project were read and no group holds one of them.
   - A Cloud Run service or job and a Cloud Function whose document names no
     account run as a default one, and Google documents which: a Cloud Run
     service or job and a function of the second generation as the Compute
     Engine default account (`<project number>-compute@developer.gserviceaccount.com`),
     a function of the first generation as the App Engine default account
     (`<project ID>@appspot.gserviceaccount.com`). Google's pages name no
     organisation policy that changes which account that is;
     `iam.automaticIamGrantsForDefaultServiceAccounts` decides only whether
     it is given Editor. Such a resource is counted and linked under that
     account and is marked wherever it is listed (`default account, not
     stated by the resource`), and an account all of whose resources were
     linked, some of them this way, says `Linked, some by the documented
     default`. The Google Cloud source still writes `GCP_Service_Account` on
     a resource only when its own document names the account. Where the rule
     cannot be applied to what was read (a function the newer API returns
     without its generation, a project whose number was not returned, a
     project ID scoped to a domain) nothing is guessed: the default
     accounts' resources are then not counted and the plan of links is
     unresolved. An account with no dog-tag
     says `Not reported`, not `No owner`, when a resource that could have
     named its application did not say which account it runs as.
   - An activity date that cannot be read is `Not reported`, not an account
     never used. Google leaves the time out of an identity it never saw used
     in the period it observed, and gives that period with each entry:
     `No sign-in recorded` is said only where the period began at least
     ninety days before the run, and the run logs the earliest date a report
     observes from. `Unused` and `No sign-in recorded` are statements about
     that period and no longer one.
   - The folders and the organisation above a project are searched one by one,
     at most twenty; beyond that, and for a binding with more members than
     the 1,500 a policy may hold, what depends on it says `Not reported`.
   - A resource that says it runs as `default` in a result that does not
     give the project's number names no account: the default account's
     resources are then not counted.
   - The same role given to the same member with and without a condition is
     held without one, whichever the policy lists first.
   Cloud Asset answers for what the reader may search: the project search is
   whole for the project because the reader holds the permission on the
   project, and says nothing of a folder or an organisation the reader may
   not search. The inventory can also lag behind IAM (see Consequences).
7. Ownership follows the dog-tag (ADR 0022). A service account has no labels,
   so it names its application by a word `dog-tag-apm12345` in its
   description, as an Entra ID tag does, or by a Resource Manager tag bound to
   it (ADR 0038). One that states none takes the dog-tag of the resources that
   run as it, read in the order of their names so that nothing follows the
   order a search returned them in, then a tag it inherits. A key takes its
   account's. An account whose dog-tag names an application is `Owned`; one
   without is `No owner`. An account that states none and is run as by the
   resources of several applications says `Owned by several applications`:
   its application is the first of their keys in order, as the dog-tag of
   every source gives it, and every key is in the list beside it.
8. Who may act as an account is read from the policy on the account and from
   the roles on the project and above that reach every account, one entry for
   each holder with the roles that let it. Nobody is left out, so the list
   and the count agree: a service account is named by its address, which is
   the identifier of a resource (one of Google's own as
   `Google service agent <address>`), a domain by its name, the holders of a
   basic role on a project as that, and a member of any other kind as
   `principal of a kind not read`. A person (`user:`) and a group (`group:`)
   are named by what stands before the `@` of the address and never by the
   address, its domain or any other text of a profile, the same in every
   cloud's identity source; a part before the `@` that is not a plain name
   is written `(name not shown)`. A federated identity (`principal:`,
   `principalSet:`) is named by its pool and its subject or attribute, with
   any address in it cut at the `@` like the others. One flag shared by the
   identity sources, `feature.identity_hide_names.enabled`, off by default,
   is for an estate that must hold no person's name. With it on, people,
   groups, domains and federated identities are not listed one by one: one
   entry counts them by kind (`3 users, 1 group, 2 federated identities
   (names hidden)`), the count beside the list stays exact, and a service
   account's and a resource's display name, which is free text, gives way
   to the fixed description and the last part of the resource name. No
   digest of an address is written in either mode: a digest of an address
   is not a secret from someone who knows the address. An address in any
   free text a node keeps (a display name, the name of a resource, a role's
   resource, a dog-tag as it was written) is replaced by `<address>`, the
   placeholder a dog-tag kept as it was written has in every source, unless
   it is a service account's. Text from outside is cut to a bound before any
   pattern is tried on it and loses its control and format characters
   before it reaches a node; an error of the Google client reaches the log
   sanitized, never through a chained traceback. No resource document is
   held: each result of the resource search is reduced, as the pager yields
   it, to the few values the source needs (an account's address, ID and
   state, a key's type, dates, algorithm, origin and state, the account a
   resource runs as).
9. A service account is linked to each resource that runs as it, in the Google
   Cloud source's workspace, by a reference of a numeric type of its own
   (`GCP_IDENTITY_RESOURCE_REFERENCE_TYPE`, `gcpIdentityResourceLink` in the
   blueprint, "Is The Identity Of"), through the cross-workspace link
   reconciler ADR 0052 uses. The identity tree is pushed after the Google
   Cloud tree, and each account says what became of its resources in
   `GCP_Resource_Link_Status`. The links are reconciled only when the Google
   Cloud tree was pushed in the same run, and a plan that is not whole
   deletes nothing: a resource that did not say which account it runs as, a
   name the Google Cloud tree lacks and a list of names that was cut are
   unresolved. Every account node, one of another project or of Google's
   included, says what runs as it, so a plan is whole whenever the read was
   and a resource moved to another account loses its link to the first. The
   names and counts the links are made from are fields of no Ardoq name:
   the mapper pushes none of them, and the Bronze copy of a node holds them
   as it holds every field.
10. With the source on, the Google Cloud source stamps the email of the account
   each of its resources runs as (`gcp_service_account`), and a GKE cluster's
   workload identity pool, from the page it already reads. The two workspaces
   join on the email.
11. Last authentication is behind a second flag,
    `feature.gcp_identity_activity.enabled`, off by default. It asks Policy
    Analyzer's two activity reports over HTTPS with the token in its own
    header, redirects refused and pages bounded. Whatever that read answers,
    it never fails the source: a refusal, a failure or a report with no
    record is one warning and `Not reported`. An account the report does not
    name is not called unused.
12. The source is switched on in Ardoq like a product, `gcp_identity`, by its
    own flag. The identity use case (`UC-19`) and the report that reads only
    what every identity source says are wanted with any identity source on.
    The product adds the report "Service Account Keys and Impersonation", the
    viewpoint "Service Account Access", a report of Google's own agents, four
    broadcasts (a grant to everyone, a default account
    with Editor, one with Owner, a key older than ninety days) and two
    charts. With the flag off the sync neither writes nor empties a field of
    the feature, and a shared field is the sync's while any identity source
    is on (`src/ardoq_sync/sync/gated_defaults.py`). A blueprint built
    without the product names neither the source nor its link type in the
    identity workspace.

## Consequences

- No new permission is needed for the project: the reader of the Google Cloud
  source already holds `roles/cloudasset.viewer`. For the roles held above the
  project it needs `cloudasset.assets.searchAllIamPolicies` on each folder and
  on the organisation, and nothing else there: a custom role holding that one
  permission is what to grant. `roles/cloudasset.viewer` there gives it too,
  with the read of every resource beneath, which this source does not need.
  For custom roles it needs `iam.roles.get` on them (`roles/iam.roleViewer`
  gives it). Until then privilege says `Not reported` wherever nothing found
  is high.
- Last authentication needs the Policy Analyzer API enabled in the project and
  `roles/policyanalyzer.activityAnalysisViewer`. It costs nothing to read:
  Google lists the recent usage of service accounts and keys among the Policy
  Intelligence features offered at no additional charge and outside the daily
  query limit of Policy Analyzer, as a preview feature, queried one project
  at a time (Policy Intelligence billing questions, read 2026-12-19). Its
  answer was never seen live: the shape is the documented one.
- The shared fields are named `Identity_*` (ADR 0054), so a Google Cloud
  service account carries no field named for another cloud. What Entra ID
  alone names (`Entra_Created`, `Entra_Account_Enabled`,
  `Entra_Expired_Credentials`, `Entra_Identity_Kind`) has a `GCP_*`
  counterpart here.
- A product is one flag. Google Cloud identity is a product of its own, not a
  part of `identity`, so that a deployment with it on and Entra ID off is not
  asked for Entra ID's types, fields and viewpoint, and one with it off is
  asked for nothing of Google Cloud's.
- Privilege is a rule over role IDs and permissions, not Google's judgement.
  A predefined role whose ID ends in `admin` administers one service, which is
  high for that service and may be harmless in its place; the reason is
  carried beside the status. `Standard` says no rule matched and no more. A
  role Google adds later is `Standard` until the data file names it, unless
  its ID or its permissions already class it.
- Google's service agents whose own role lets them act as a service account
  or grant access (the Compute Engine, Kubernetes Engine, Cloud Run and
  Pub/Sub agents among them) are nodes of kind `Service account, Google managed`, and are
  listed on every account they may act as. That is what the roles allow.
- An agent that holds only the roles Google gives its service says
  `Managed by Google` in `Identity_Privilege`, with what the roles allow
  beside it, so that six agents a project do not crowd every list of high
  privilege identities: a report, a broadcast or a chart that reads the level
  counts none of them, the product's report of accounts leaves them out
  (a report of the blueprint may now name the components it lists), and one
  report lists the agents. An agent the estate gave a role of its own stays
  `High privilege`. `GCP_Public_Access` says `Public` on an account everyone
  may act as and on a project where everyone holds a role, and has a
  broadcast of its own. `Not public` says only that everyone was found to hold no role that lets them act as the account, or, on the project, no role on it or above: everyone holding some other role on an account's own policy, one that only reads it for instance, leaves the account `Not public`.
- An agent says `Managed by Google` only while its address names the project read (`service-<project number>@` or `<project number>@`), it holds no role on any service account, and every role it holds is the one Google's service agent reference gives its domain, bound on the project itself (a role on a folder or the organisation above, its own included, is the estate's doing) (`service_agent_domains.roles` of the rule file, read 2026-12-19); an agent of another project, one named any other way and one holding another service's role are classed like any other account. The reference does not list every grant Google makes: on the test project five of six agents say `Managed by Google`; the Google APIs agent (`cloudservices.gserviceaccount.com`) holds `roles/compute.instanceGroupManagerServiceAgent`, which the reference does not give its domain, and says `High privilege` until the role is added under its domain in the rule file. An agent named any other way, such as one of an organisation or a folder, is never `Managed by Google`.
- A custom role that was not read, held on a service account's own policy,
  may let its holder act as that account. Its holder says `Not reported`
  where that account is high privilege or of unknown reach, as does whoever
  may act as the holder; held by members that are not read or by everyone,
  no account is called less than high and `GCP_Public_Access` says
  `Not reported`. Nothing says the holder does act as the account.
- A grant on a service account the search returned without the document that names it reaches an account of unknown privilege: a role that acts as an account, or a custom role that was not read, on such an account leaves its holder and whoever may act as the holder `Not reported`, every account when a group or everyone holds it, no list of whom an account may act as whole, and `GCP_Public_Access` `Not reported`.
- The rule file is also refused for a key written twice, for nesting past
  its lists, for a role of two classes, for a service agent's role whose ID ends as a
  high role's does, for a project's own domain among
  the agents' and for a high or act-as role that `witness_permissions` does
  not tie to a permission the search asks for.
- Policy Analyzer was enabled on the test project and the role granted on
  2026-12-19, after which both reports answered 200 with an empty object:
  Google had observed nothing yet. An empty report is `Not reported` with a
  warning that names no role. An answer with entries was not seen live.
- A custom role was read live on 2026-12-19: the reader was given `roles/iam.roleViewer` (`testIamPermissions` then returned `iam.roles.get` and `iam.roles.list`, and the role was readable), and a custom role holding `iam.serviceAccounts.actAs`, `storage.buckets.list` and `storage.buckets.update` was bound to a test account on the project for the length of the check. The account was in the resource search at once and the binding in the policy search within ten minutes. The permission search explained the role with `iam.serviceAccounts.actAs`; the search restricted with `roles:(...)` returned the project's policy with that binding alone and all three permissions. The source said `High privilege` of the holder, with the role as the reason, listed it with that role among those who may act as each other account, and said it may act as every service account of the project. The binding, the account and the role were removed afterwards (a deleted custom role stays soft-deleted for some days).
  What a permission search leaves out for a reader without `iam.roles.get`
  was not seen: the reader held it by then.
- The rule file is checked when it is first used, not when a module is
  imported: a missing or misspelt key, a list whose emptiness would switch a
  rule off and a threshold that is not a whole number above zero are refused
  with an error that names the key, and the identity source is then off for
  the run. Nothing else reads the file, so the Google Cloud source and the
  rest of the sync run on.
- A search of what roles allow is believed only when it explains every role
  bound in its scope that the rule file says holds such a permission (the
  act-as roles and the roles high by name), not only `roles/owner`.
- A role that may set the policy of a project, a folder or an organisation
  lets its holder give itself any role on the accounts beneath, so its
  holder is listed among those who may act as each of them.
- A permission that is high by itself (the value of a secret, the metadata
  or the login of an instance) makes any role that holds it high, a custom
  role of one service included.
- A custom role that was not read leaves `Not reported` not only its holder
  but every account that may act as its holder, through every step, and
  every account when members that are not read hold it.
- A resource that names something where its account should be, and it is no
  service account's address, runs as an account this source cannot tell: it
  is unresolved, never counted under the documented default.
- Whether `projectOwner:`, `projectEditor:` and `projectViewer:` take in
  those who hold the role by inheritance is not documented, so holders on a
  folder or the organisation above are taken to be among them, and where the
  policies above were not read the member stands for holders not read.
- Whether the search of a folder or an organisation returns the policy set
  on the scope itself was not seen live: the project read has neither. An
  organisation always has a policy, so one returned without it is not read;
  a folder may have none, and one returned without it is taken to have none.
- What is not seen: a role the account holds in another project, deny
  policies, the members of groups, and whether a condition on a binding ever
  holds (a conditional binding is counted and marked). An account can
  therefore hold more than its node says, and never less than what was found.
- The Cloud Run and Cloud Functions paths, the GKE cluster's node account and
  workload identity pool, and a policy set on a service account were not
  present in the project read; they follow Google's REST references and are
  covered by tests on documents of that shape.
- Whether an account is enabled is what the inventory holds. An account
  disabled in IAM still came back `ENABLED` from the search 32 minutes later,
  so the field can say enabled of an account disabled since; it errs towards
  showing an identity as live. An architect should read every fact of this
  source as the inventory's, which may trail IAM by tens of minutes: a change
  made in IAM within the last hour may not be in the report yet, and an
  account just disabled or a key just deleted is confirmed in IAM itself.
- One project is read, the one the credential names, as the Google Cloud
  source reads one.
- An account of another project that holds a role only on a folder or the
  organisation is a node while the policies above the project are read. On a
  run that cannot read them it is absent from the tree and kept in Ardoq by
  the aligner, and for that run the canonical model and the links keep what
  they had; an estate whose reader never could read them never has such a
  component, and its accounts say `Not reported` of what they hold above.
- A connection from an account to one it may act as is written and never
  removed by the push, as every tree's connections are; a grant that was
  withdrawn leaves its connection until the component goes.
- A Cloud Run service or job or a Cloud Function that names no account is
  linked to the default account Google documents, on the word of the
  documentation and not of the resource, and says so. While one function of
  the project names neither its account nor its generation, the links of the
  project are added to and never removed, and the default accounts'
  resources are not counted.
- Names of people and groups are shown by default, by a decision of
  2026-12-19, the same in every cloud's identity source; with the shared
  setting on they are counted by kind and none is named.

## Note, 2026-12-28: a report of Policy Analyzer with entries

Nine days after the API was enabled both reports held entries. An account and a
key are named as documented, a key by its account's email and its own ID, and
each entry states the day of the last sign-in and the period Google observed.
The accounts and the key that had signed in said `Active` with that day. An
account Google saw no sign-in of was not in the report, and said `Not reported`,
as decided: a name that is missing is not an account that was never used.
