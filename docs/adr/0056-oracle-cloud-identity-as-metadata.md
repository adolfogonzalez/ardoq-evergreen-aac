# 0056. Read Oracle Cloud identity and access as metadata

- **Status:** Accepted
- **Date:** 2026-12-19

## Context

ADR 0047 put Microsoft Entra ID's application identities on the model: who owns
each, when its credentials lapse, what it may do and when it last signed in. An
estate that also runs on Oracle Cloud has the same questions there and no
answer. The OCI source reads resources through Resource Search and says nothing
of who may sign in to the tenancy or what a policy lets them do.

Oracle Cloud holds that in its Identity and Access Management service: users
and their credentials, groups, dynamic groups whose matching rules admit
instances and other resources as principals, and policies written as
statements. A tenancy keeps its users either in the classic service or in
identity domains.

Every name below was read from Oracle's documentation and from the OCI Python
SDK, release 2.195.0, and then run read-only against a live tenancy on
2026-12-19, as the reader the OCI source signs in as and as an administrator.
What could not be run is listed under "Not verified".

## Decision

A new source, `OCIIdentity`, behind `connector.oci_identity.enabled`, off by
default. It reads the Identity API of one tenancy and pushes to the identity
workspace that ADR 0047 created.

### No secret of its own, and one optional setting

The source signs with the API key the OCI source uses (`OCI_CONFIG_*`) and
pushes to `IDENTITY_ARDOQ_WORKSPACE_ID`. It needs neither the OCI source nor
the Entra ID source to be on. Without the workspace, the tenancy, the key or
the OCI SDK it stays off. Each request has a connect and a read timeout and the
SDK's bounded retry. Its one setting, `OCI_IDENTITY_RESOURCE_REFERENCE_TYPE`,
is optional and holds no secret: the numeric reference type of the link from a
dynamic group to the resources it admits. One flag it shares with every
identity source, `feature.identity_hide_names.enabled`, is described under
"A person's name".

### What is read

| Read | Operation | Kept |
|---|---|---|
| Users | `ListUsers` | Name (what stands before an `@`), state, day made, whether a second factor is activated, last successful sign-in, whether the user may use a console password, tags |
| Groups and their members | `ListGroups`, `ListUserGroupMemberships` for each group | Name, state, day made, tags, member count |
| Dynamic groups | `ListDynamicGroups`, then `GetDynamicGroup` for each | Name, state, tags and the matching rule. The listing returned no rule in the live run; the single read did |
| Policies | `ListPolicies` in the tenancy and in each compartment `ListCompartments` returns | Name, statements, the compartment it is attached to, tags |
| Credentials of each user | `ListApiKeys`, `ListAuthTokens`, `ListCustomerSecretKeys`, `ListOAuthClientCredentials`, `ListSmtpCredentials`, `ListDbCredentials` | Of each: its kind, state, the day it was made and the day it lapses. Nothing else |
| Identity domains | `ListDomains` | Display name, type, licence type |
| The tenancy | `GetTenancy` | Its name |
| Regions | `ListRegionSubscriptions` | The name and state of each region the tenancy is subscribed to |
| Resources | Resource Search, `query all resources`, in every subscribed region; `ListResourceTypes` | The OCID and compartment of each, to resolve matching rules against, and the names of the types the search lists |

Every request is a read. Listings are paged 100 at a time and bounded: 1,000
pages and 100,000 records of a listing, 2,000 compartments, the credentials of
2,000 users, the rules of 2,000 dynamic groups, the members of 2,000 groups
and 200,000 resources of the search. A tenancy beyond a bound is read in part
and says so: what lies beyond it says `Not reported`.

### Metadata only

Of a credential the source keeps its kind, its state and two dates. The record
is cut down to those as it is read, so a key's value, a fingerprint, a
credential's identifier and its description reach no node, log line or file.
No address is kept: of a user's sign-in name that is an address only what
stands before the `@` is, and an owner tag is read only for whether it holds a
value. A policy statement and a matching rule are kept as text, on one line,
cut to 8,000 characters before anything else is done to them and to 256 as
they are kept. In that text an address, with or without a dotted domain, is
replaced by `<address>`, the value a condition compares `user.name` with,
which is everything from the operator to the comma or brace that ends the
condition, by `<name>`, and every character a page would act on and not show (a control
character, a direction override) by `?`; a name is cleaned of those characters
the same way. A dog-tag's raw value and the tokens it holds that are no key
lose any address in them too, for every source, in `utils/dog_tag.py`.

A failed request is logged with its status and the service's code alone,
because the SDK's error text names the address asked and that address holds an
OCID. The error the source raises does not chain the SDK's, so a traceback the
run logs does not carry it either.

### A person's name

A user's component carries the user's name as the console shows it: for a
sign-in name that is an address, what stands before the `@`. Never the
address, its domain, the description or any other field of the profile. This
is the same for every identity source, so an architect reads names the same
way across clouds.

An estate that must hold no person's name switches
`feature.identity_hide_names.enabled` on. It is one flag for every identity
source, off by default, defined beside the helper every identity source names
a person with (`utils/identity_names.py`). With it on, a user is named by its
kind and the first twelve characters of a digest of its OCID (`OCI user
4f2a9c1b07d3`), which names nobody and is the same on every run, and Microsoft
Entra ID's owners are counted and not named. The component keeps the OCID in
its `oci_id` field either way, which is what an administrator searches the
console for, so the reports stay usable with names hidden. Groups, dynamic
groups and policies name no person and keep their names.

Twelve characters of the digest are 48 bits: among 50,000 people two share a
label about once in 225,000 estates. Should two ever meet, the rule every tree
is pushed under (`qualify_duplicate_names`) tells them apart, as it does any
two nodes of one name: each takes ` (<name of its parent>)`, and where that is
still not unique, ` [<eight characters of a digest of the node's ID>]`.

The key and the label are digests of the identifier a source gives, so that
identifier must itself name nobody: a source keys a person by the cloud's own
opaque identifier (an OCID, IAM's unique ID, a directory object ID), never by
a sign-in name or an address. The helper refuses an identifier that is or
holds an address (`PersonalIdentifierError`), whatever the source.

### A person's component is renamed in place

Ardoq finds a component by its name, so a person whose name changes would
become a second component and leave the first an orphan. Switching the flag
changes every person's name at once: that is more than the deletion breaker's
20%, so the old names would stay in Ardoq, be logged at each run and be kept
in the run's state, in the estate that asked for no names.

A person's component is therefore found by a key and not by its name. The
description of the component ends with `Identity key:` and twenty hexadecimal
characters, a digest of the cloud's own identifier of the person, which names
nobody and never changes. Before a tree is pushed, in each environment, the
sync reads the workspace's components and renames, by its Ardoq ID and in
all-or-nothing batches, each component of the same source whose key is a
node's and whose name is not (`sync/identity_rename.py`). Nothing is deleted,
no orphan is marked, the breaker counts nothing, and the audit event
`ardoq.identity.renamed` and the log line carry a count and no name. An
environment that missed a rename, because it could not be reached, makes it
when it is next reached, by the same key: nothing is deleted there and no
person is made again under a name.

A key two components of one source carry names no one of them. Neither is
renamed, neither is marked as an orphan, counted by the breaker, held back,
deleted or named in a log line; one warning and the audit event
`ardoq.identity.key_conflict` say how many keys and how many components, and
they stay as they are until an administrator leaves one component with each
key. The person's node is still pushed under its own name.

With names hidden, a component whose person is no longer read is given the
label too, read off its own description, before it ages out as an orphan, and
the orphan mark the run's state keeps for it moves to the label. Only a
component of the source, of a resource type the source says is a person, whose
description is the kind and the key as the sync writes them, is relabelled: a
key line someone added by hand to another component invents no label.

The identity sources share one workspace, so a tree's log of orphans names
only the components of the tree's own source: another source's people, whom
this tree never holds, are never logged by it. With names hidden the orphans
are counted and not named, as are names that had to be qualified. With names
hidden no log line, audit event or run state written by the sync holds a
person's name.

Every identity source shares this. A source provides four things: a person's
node named by `person_name(flags, kind, name, identifier)`, the description
`keyed_description(kind, identifier)`, and on the root node of its tree the
unpublished fields `identity_names_hidden` and `identity_person_types`, the
resource types that are people. Oracle Cloud's identifier is the OCID; AWS
IAM's is the unique ID.

### The same words as Entra ID

An Oracle Cloud identity writes the fifteen attributes every identity source
shares (`Identity_*`, ADR 0054), with the same values, wherever the meaning is
the same: what kind of identity it is, when it was made and whether it is
enabled, whether someone answers for it, its credentials and their standing,
what it may do and how far that reaches, and when it was last used.
`Identity_Kind` is one list for every cloud, to which this source adds
`OCI user`, `OCI group`, `OCI dynamic group` and `OCI policy`. The report
"Expiring Application Credentials", which reads shared fields only, therefore
lists Oracle Cloud identities beside Entra ID's and AWS's, and one privilege
vocabulary serves the three clouds.
Sixteen attributes are Oracle Cloud's own (`OCI_Identity_*`). An Oracle Cloud
identity writes no `Entra_*` field.

The component types are the source's own (`OCI Tenancy`, `OCI Identity Domain`,
`OCI User`, `OCI Group`, `OCI Dynamic Group`, `OCI Policy`): an Oracle Cloud
group is not an Entra ID service principal, and a shared name would make one
workspace type mean two things.

### Privilege from policy statements

`Identity_Privilege` on a group, a dynamic group or a user (through its groups) is
the most the statements that name it allow:

- `High privilege`: a statement that manages or uses `all-resources` in the
  tenancy; one that manages `policies`, `users`, `groups`, `dynamic-groups`,
  `domains`, `credentials`, `identity-providers` or `authentication-policies`
  in the tenancy; one that uses `dynamic-groups` there; two statements of one
  holder that together change users and change groups, which put any user in
  any group; or, where any statement read has a condition on a tag, one that
  uses or manages `tag-namespaces` in the tenancy.
- `Broad read`: a statement that reads `all-resources` in the tenancy.
- `Standard`: anything narrower. `No permissions`: no statement names it.
- `Not reported`: what the identity holds is not wholly known and nothing read
  is high. That is policies that were refused, a compartment whose policies
  were refused, a statement that is not the documented grammar, a statement
  that grants a list of permissions (which is not classed), and a user whose
  group memberships were not returned.

A condition after `where` and a `deny` statement narrow a grant and are not
weighed, so a level is never lower than the truth for want of reading them. A
`define` and a `deny` grant nothing. A statement for `any-user` or `any-group`
counts for every identity.

The verbs are classed by Oracle's own table of permissions, read on
2026-12-19. `use dynamic-groups` carries `DYNAMIC_GROUP_UPDATE`, which rewrites
a matching rule and so admits any resource to the group's rights: it is high.
`use` adds no permission to `read` for policies, credentials, identity
providers and authentication policies, and for users and groups it adds the
update that moves a user between groups only when both are held, which is the
pair above. Oracle warns that where policies test tags, whoever applies tags
confers access; applying a defined tag needs the use of its namespace, so that
is what is classed, and only where a statement read does test a tag.
`manage compartments` creates, updates, deletes and recovers compartments and
is not classed: to tag one, the namespace is needed as well.

The tenancy is the root compartment, so a statement that reaches `compartment
id <the tenancy's OCID>` or `compartment <the tenancy's name>` reaches the
tenancy and is classed so. When the tenancy's name could not be read, a
compartment named by a single name may be the root: that statement is not
classed, and what it names says `Not reported` unless something else is high.

A statement is read by the documented grammar only. The subject is `group`,
`dynamic-group`, `service` or `resource` once, then names or `id <OCID>`
separated by commas (`group A, B`), or `any-user` or `any-group`. `group A,
group B` and a list that mixes groups and dynamic groups are not documented
and count as unread, as does `in tenancy` with words after it and, on an
`allow`, another tenancy. One statement that is not read may grant anyone
anything, so it leaves every identity that is not already high at `Not
reported`. That is deliberate: the source fails closed, and the policy's own
component shows the statement.

A count of permissions is written only for a whole read. Beside `Not reported`
it would pass for all an identity holds. Every list has as many entries as
what it lists, repeats included, and one that is cut at fifty ends with how
many it leaves out.

### A matching rule is resolved or says it is not

A dynamic group lists the resources its rule admits only when the rule is one
the source can resolve without guessing: `instance.id`,
`instance.compartment.id`, `resource.id` and `resource.type` (with or without
`resource.compartment.id`), compared with `=`, as one condition or inside one
`ANY` or `ALL`. The resource type is the second part of an OCID, as Oracle
documents it. A rule that names a tag, uses `!=`, nests a group or names a
compartment without a type, or is not the documented syntax, says `Not
resolved` and lists nothing.

The resources are those the reader's own search returns, and a search answers
with what its caller may see and nothing of the rest. Resource Search is also
regional. So `OCI_Identity_Rule_Resolution` is:

- `Resolved`, with a count, only when every region the tenancy is subscribed
  to was searched whole, the search lists every type the rule names, and the
  policies show the reader to see every resource: every policy and every
  group's members were read, no statement denies, and one with no condition
  gives a group of the reader, or everyone, a verb on `all-resources` in the
  tenancy. A count of zero is then a rule that admits nothing.
- `Resolved in part`, with the resources found and no count, when resources
  were found and the reader is not shown to see everything. There may be more.
- `Not reported` when a region failed, was not ready, was named by anything
  but lower-case letters, digits and hyphens or held more than the bound, when the regions could not be listed, when the rule names a type the
  search does not list (by that name, or by a resource of the type among what
  it returned), when the rule was not returned, and when nothing was found by
  a reader not shown to see everything. A zero is never written there.

### A dynamic group is linked to the resources it admits

A resolved dynamic group is tied into the model, not left as a list of OCIDs.
The identity tree is pushed after the OCI source's tree, and each OCID a group
admits is looked up in that tree, where every resource carries its OCID. For
each one found, a reference of the type `OCI_IDENTITY_RESOURCE_REFERENCE_TYPE`
goes from the dynamic group, in the identity workspace, to the resource's
component, in the OCI source's workspace, through the cross-workspace link
reconciler ADR 0022 and ADR 0052 use. A policy is already connected to the
dynamic groups its statements name, and a Business Application to every
component whose dog-tag names it (ADR 0022), the resource and the dynamic group
among them. So the path application, resource, dynamic group, policy is one the
viewpoint walks, and the group names the applications of the resources found
in `OCI_Identity_Resource_Applications`, which the report shows.

A dynamic group carried from an earlier read, because the groups could not be
listed this run, takes no part in the links: the OCIDs it names are those of
the day it was read. It makes no link, the plan is unresolved and says how
many groups were not read, so the links they had stay, and the group's status
is `Not reported`.

Every dynamic group says what became of what it admits, in
`OCI_Identity_Resource_Link_Status`, written before the tree is pushed:

- `Linked`: every admitted resource was found and a reference type is set.
- `Partly linked`: some were found; others the OCI tree lacks, the rule
  admits more than the 2,000 OCIDs a group keeps for its links, or the rule
  was resolved in part.
- `Found, no reference type`: resources were found and the setting is not
  set, so no reference is written.
- `Not in inventory`: the OCI tree was pushed and holds none of them.
- `OCI source not read this run`: the OCI source is off, failed or was left
  out of the run.
- `No resources admitted`: the rule was resolved and admits nothing.
- `Rule not resolved`: the rule is one the source does not resolve.
- `Not reported`: the rule, or the identity source's own inventory, was not
  read.

No link is ever written to a component that is not there: a link is planned
only for a resource the OCI tree of the same run holds, and one whose ends do
not each match exactly one component in Ardoq is counted unresolved and not
written.

Links that no group declares any more are deleted, and only links of this
type to the OCI source's components. Deletion needs a whole answer. With both
flags on and a read that was partial, nothing is deleted:

- the listing of dynamic groups was refused: the tenancy node records that,
  and the plan is unresolved, since no group is not the same as groups that
  were not read;
- a group's rule was not returned, or the identity source's inventory search
  failed or ran past its bound: that group says `Not reported` and is
  unresolved;
- the OCI tree lacks an OCID a group names (the two sources search
  separately, and a resource may appear between them): the group says `Partly
  linked` or `Not in inventory`, and the OCID is unresolved;
- a rule admits more resources than a group keeps OCIDs for, or was resolved
  in part by a reader not shown to see every resource: `Partly linked`, and
  unresolved.

A link is therefore deleted only when every subscribed region was searched
whole and the reader is shown to see every resource.

When the OCI source's tree was not pushed at all, no plan is made for its
workspace and its links are left exactly as they are. A rule that was read and
is not one the source resolves is a whole answer: the group names nothing,
and any link it had from an earlier rule is removed.

### Ownership by tags

Oracle Cloud identities have no owner object. An identity is `Owned` when a
free-form tag or a tag of any namespace names an owner (`Owner`, `owner_email`)
or carries a well-formed dog-tag, and `No owner` otherwise. `CreatedBy`, which
Oracle sets, is not an owner. A dynamic group's dog-tag names its application,
as a cloud resource's does.

A defined tag is governed: only who may use its namespace can set it, where
anyone who may update the identity can set a free-form one. Where a defined
tag names a dog-tag, it alone is read, and a free-form tag neither displaces
it nor adds an application to it, and where a defined tag names an owner the
free-form owner tag is not read. One cloud answers one way: the OCI source
reads a resource's owner and dog-tag by the same rule, through the same
helper (`connectors/oci_tags.py`). It read the free-form owner first and the
dog-tags of both kinds together before; what a resource says changes only
where a defined tag names an owner beside a free-form owner tag, or where both
kinds carry a dog-tag. A defined dog-tag that is empty, or holds delimiters
alone, states nothing, and the free-form one is then read. A free-form owner
tag beside a defined one, whether it disagrees, agrees or is empty, is left
off the resource's tags, because an owner is
read from the first field that holds an address and a defined value that is
none would otherwise let the free-form tag answer after all.

### Required and optional reads

Users and groups are the source's contract: refused or failed, the source fails
for the run and nothing is pushed. Every other listing is optional. One the
reader is refused (401, 403, or the 404 Oracle answers where it will not say
whether a resource exists) says `Not reported` on what it would have filled,
with one warning for the kind, and the source goes on. Any other failure of an
optional listing fails the source, since it is not known to be a refusal.

A listing that was refused says nothing of what Ardoq already holds, and a
reader may be refused a kind for good. The source names the kinds it may go
without and the kinds it could not list this run (dynamic groups; identity
domains; policies, when the tenancy's, the compartments' or one compartment's
were refused or lay beyond the bound). After each read the sync keeps the
components of each such kind that the read listed, whole, in a file of the
kind's own beside the run's state (`carried_kinds/`, one file for each
workspace, source and kind, within the 256 MiB limit of a source's Bronze
copy), and the digest of that file in the run's state
(`sync/unread_kinds.py`). There is no limit of components: a kind of any size
the source can read is kept. The file is written as it is given and not
through the redaction the run's state goes through, which replaces a value
whose field is named for a credential: those fields hold dates and counts
here, and a replaced value would be pushed in its place. Only a file with the
digest the state knows is used.

When a later read cannot list the kind, those components are put back in the
tree, a parent before its children and with every field they had, each with a
line in its description, `Not read since <date>`, and the field
`not_read_since` for Bronze and the canonical model. This happens before the
run stamps the tree against the other sources, so a carried component is
stamped, pushed, staged for the canonical model and published like any other:
nothing of the source is withheld, however long the refusal lasts. A carried
person takes the name this run would give it: with names hidden, its label,
and the file is written again with the label so that no name stays at rest.
When the listing is allowed again the read replaces what was carried and the
line goes.

A kind whose last read cannot be used (the file is gone, is not what the state
knows, or the state itself was lost) is not carried, and nothing is pushed
from it. What Ardoq holds of it is then spared by the aligner: not marked as
an orphan, not counted by the deletion breaker, not deleted, and each
component is made to say `Not read since <date>`, or `Not read since an
unknown date` when no state says which, by an update of its description in
every environment, written once. Bronze and the canonical model keep the kind
too: the records Bronze last held of it are kept in this run's copy and
staged again, each marked `not_read_since`. Left out of a staged batch, the
kind's entities would turn `STALE` after seven days (`canonical/tombstone.py`:
an entity none of whose records was seen in its source's last week of batches),
which is why it is never left out. Where those records cannot be used either,
because Bronze replaced a credential-named value in one or its copy cannot be
read, the source's Bronze copy, canonical records and links keep what they
had for the run, as they do when the deletion breaker trips, and its tree is
still pushed.

A kind that was never read, of which nothing is held anywhere, has nothing to
carry or spare and holds nothing back. A kind that was listed again is unread
no more, whether or not it is optional; one that is no longer optional, and a
source that is switched off, are dropped from the state with their files.
Microsoft Entra ID's Conditional Access policies, whose listing is optional in
the same way, are treated the same way.

An unread kind has no age limit, so it is said on every run: one warning and
one audit event `sync.kind.unread` for each kind, after the trees are pushed,
naming the source, the kind, since when it is unread, the day it was last
read, whether it is `carried`, `spared`, `withheld` or `absent`, and how many
components that is. The run's state holds the same under `unread_kinds`,
beside the deletion breaker's `aligner_withheld`.

The date is in the description and not in a field of its own, so a workspace
that does not have this source is asked for no new field. The members of each group
are listed by group: one group refused, or beyond the bound, leaves the others
connected, and a user then does not list its groups or count its permissions.
The tree push adds and updates references and removes none, so a connection
that a partial read left out stays in Ardoq.

### What the source says of sign-in

`OCI_Identity_MFA` is `MFA enabled` when the Identity API's `isMfaActivated`
is true for a user who may use a console password, and `MFA not activated`
when it is false. The flag was seen true for a user enrolled with an
authenticator application in an identity domain and false for one with no
factor. Whether a factor of another kind sets it, and whether a sign-on policy
demands a factor at sign-in, the Identity API does not tell, so the value says
what the flag says and not that the user has no second factor.

The SDK returns every attribute of a user, empty where there is none. A read
in which no user carries a day of last sign-in therefore cannot tell "never
signed in" from "not recorded", and every user says `Not reported`; a day that
is given and cannot be read says the same.

A credential's day that is given and cannot be read is never taken for no day.
An expiry like that makes the standing `Not reported`, and a credential in use
with no day it was made makes the rotation `Not reported` unless one that has
a day is already overdue.

### A product of its own

The flag switches on the readiness product `oci_identity`, the sixteenth. Its
types and its sixteen fields are wanted only with it. The fifteen shared
attributes are owned by `identity`, `aws_identity`, `gcp_identity` and
`oci_identity`, each for the fields its source writes; use
case UC-19 and the report "Expiring Application Credentials" are wanted with any of
them; and the sync withholds a shared field's default only while every
identity source is off. Had the source joined the product `identity`, an Entra
ID tenant would be asked for Oracle Cloud's types and fields.

It adds three reports ("OCI Users Without MFA", "Credentials Due for
Rotation", "Dynamic Group Members"), the viewpoint "Oracle Cloud Identity and
Access", a weekly broadcast for a console user whose second factor is not
activated and a chart of `OCI_Identity_MFA` on the CISO's dashboard. A
blueprint, and the readiness requirements, built for any set of products
without `oci_identity` are byte for byte what they were before this source
existed: the product is left out of a use case's list of products, the source
out of its list of sources and the link's reference type out of the workspace
unless the product is on.

## Consequences

- An architect sees Oracle Cloud's users, groups, dynamic groups and policies
  beside Entra ID's identities, in the same fields and reports.
- The reader needs one statement it does not have for the OCI source alone:
  `Allow group <group> to read users in tenancy`. With `inspect all-resources`
  only, Oracle refuses the credential listings of every user but the key's
  own, and those users say `Not reported`. The statement was granted on the
  test tenancy on 2026-12-19 and the whole read verified live with it.
- A rule's resources are counted only for a reader the policies show to see
  every resource. `inspect all-resources in tenancy`, which the OCI source
  already requires, is such a statement.
- A reader that is permanently refused a kind keeps the last read of that
  kind, marked with the date, until the listing is allowed again, and the
  rest of the tenancy stays current in Ardoq, the canonical model and the
  links. A component deleted in the cloud while its kind is unread stays,
  under its mark, until the kind is read again.
- The store holds one more folder, `carried_kinds/`, with the last read of
  each optional kind. With names hidden it holds labels, not names.
- A source whose kind is unread, whose last read is lost and whose Bronze
  records of the kind hold a replaced value keeps its Bronze copy, canonical
  records and links as they were until the listing returns. None of the kinds
  that are optional today has such a field.
- Switching `feature.identity_hide_names.enabled` renames people's components
  in place. A component written before the key existed carries none and is
  found by its name, as before; both identity sources that name people have
  written the key since their first release.
- A source may key a person only by an identifier that names nobody; one that
  offered an address would fail its read.
- A dynamic group's links need the OCI source on in the same run and a numeric
  reference type in the identity workspace. Without either the group says so
  and no reference is written.
- The credentials of each user cost six requests, each compartment and each
  group one and each region's search its pages, so a large tenancy is read
  slowly and, beyond the bounds, in part.
- The level is the most the statements allow. An identity a `where` condition
  or a `deny` statement confines is shown as holding more than it can use.
- The fifteen shared fields are named `Identity_*` (ADR 0054); a tenant that
  held them as `Entra_*` fills the new fields at its next run.
- A tenancy's users in an identity domain other than the default are not read.
  The domain is drawn and says so.

## Not verified

- A tenancy without identity domains. The tenancy run against has them, and
  the classic Identity API answered for its default domain.
- An identity domain that is not the default. The Identity Domains API listed
  users and groups for the reader and an administrator, and refused both the
  credential listings, so it is not used.
- Auth tokens, customer secret keys, OAuth client credentials, SMTP
  credentials and database credentials: the tenancy holds none, so their
  records are built from the SDK's models. API keys were read live, and the
  six listings answered for the reader and for another user.
- A second subscribed region: the tenancy has one. Every region is searched
  through the same code, tested against a fake of two regions.
- A second factor that is not an authenticator application, and a sign-on
  policy that demands one: see "What the source says of sign-in".
- Policies in a compartment, a federated user, and `deny`, `admit` and
  `endorse` statements, which were read from the documentation.
- A function as a matched resource: the tenancy holds none.
- The links in a live Ardoq tenant. The planning, the statuses and the
  reconciliation are tested against the link reconciler; no reference of the
  new type was written to Ardoq.

## Alternatives considered

- **Join the product `identity`.** One switch for both clouds, but each tenant
  would be asked for the other cloud's types and fields. Rejected.
- **Fields of its own for everything.** No shared name, but two sets of
  reports and two privilege vocabularies for one question. Rejected.
- **The Identity Domains API.** It reaches every domain, but refused the
  credential listings to the reader and to an administrator in the live run.
  Rejected until a tenancy needs it.
- **Evaluate `where` conditions and `deny` statements.** A truer level, at the
  cost of an evaluator for Oracle's policy language whose errors would hide
  privilege. Rejected: the level stays an upper bound.
- **Resolve tag rules.** Possible only by reading every resource's tags with
  the reader's sight of them, which a rule evaluated by Oracle does not share.
  Rejected: such a rule says `Not resolved`.
