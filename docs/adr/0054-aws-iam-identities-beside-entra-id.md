# 0054. Read AWS IAM identities beside Microsoft Entra ID, in the same fields

- **Status:** Accepted
- **Date:** 2026-12-19

## Context

ADR 0047 put what applications sign in as in Azure on the model: who answers
for each identity, when its credentials lapse, what it may do and whether it is
used. An estate on AWS has the same questions and none of the answers. The AWS
source reads resources through Cloud Control; it says nothing of the role a
function runs as, of who outside the account may assume a role, of an access
key nobody rotated or of a person who signs in to the console without a second
factor.

IAM answers all of it with three reads. One returns every role, user, group
and policy of the account with their relations. One returns a report of every
user's credentials. Both are whole-account reads that many organisations keep
from a reader, and the second is made in two steps: the report is asked for,
then fetched when IAM has made it.

ADR 0047 named its fields for Entra ID (`Entra_Ownership`, `Entra_Privilege`)
and said the identity sources of the other clouds would share its workspace. A
report over that workspace that must name one field for each cloud is a report
for each cloud.

IAM also returns what must not be kept. A trust policy can hold an external ID,
which is a shared secret in all but name. The credential report does not hold a
key's ID, but the listing of keys does. An owner tag holds a person's address,
and a user's name can be one. A user is a person, and some organisations may
not show a person's name in an architecture tool at all.

## Decision

1. A source `AwsIam`, behind `connector.aws_iam.enabled`, off by default, is a
   connector of its own (`src/ardoq_sync/connectors/aws_iam.py`), described in
   the source descriptor (ADR 0040). It pushes to the `identity` workspace
   (`IDENTITY_ARDOQ_WORKSPACE_ID`) of ADR 0047 and has no setting of its own:
   it signs in with the access key the AWS source uses, through the session
   that source builds, and needs `boto3`. Without the key, the workspace or
   `boto3` no connector is built and no call is made.
2. The fields that mean the same for every identity source are named for no
   cloud, fifteen of them: `Identity_Kind`, `Identity_Created`,
   `Identity_Enabled`, `Identity_Ownership`, `Identity_Credential_Count`,
   `Identity_Credentials`, `Identity_Credential_Expires`,
   `Identity_Credential_Status`, `Identity_Expired_Credentials`,
   `Identity_Permission_Count`, `Identity_Permissions`, `Identity_Privilege`,
   `Identity_High_Privilege`, `Identity_Last_Used` and `Identity_Activity`.
   The rule: a fact more than one cloud states is one shared field, so one
   report lists the identities of every cloud by the same columns; a field
   keeps a cloud's name only for a fact that cloud alone has.
   `Identity_Kind` is one list for every cloud, each value in the words of
   the cloud that has the thing: `App registration`, `Service principal`,
   `Managed identity, system assigned` and `Managed identity, user assigned`
   from Entra ID; `IAM role`, `AWS-managed role`, `IAM Identity Center role`,
   `IAM user` and `AWS root user` from AWS. A source that follows adds its
   kinds to the list (`IDENTITY_KINDS`). A source writes a shared field where
   it has the fact and leaves it out where the cloud has none: AWS writes no
   `Identity_Enabled`, since IAM has no state that switches a role or a user
   off. A field a source never writes is not that source's: it is not in the
   source's list of fields, so with AWS identity on and Entra ID off no
   workspace is asked to hold `Identity_Enabled`, it is not required of an IAM
   type when both are on, and no report of the AWS source reads it. AWS writes
   `Identity_Expired_Credentials` only on a user and the root user
   whose row of the credential report is whole, counting a console password
   the account's policy made lapse (a key and a certificate do not lapse).
   The root user's `Identity_Created` is its row's creation time, the only
   place IAM gives it. They and their words (`Owned`,
   `No owner`, `High privilege`, `Broad read`, `Standard`, `No permissions`,
   `Valid`, `Expires soon`, `Expired`, `No credentials`, `Active`, `Unused`,
   `No sign-in recorded`, `Not reported`, `Not applicable`) are constants of
   `src/ardoq_sync/identity_attributes.py`, which imports nothing. The Entra ID
   source's fields of those meanings are renamed to them
   (`Entra_Last_Sign_In` becomes `Identity_Last_Used`, `Entra_Identity_Kind`
   `Identity_Kind`, `Entra_Account_Enabled` `Identity_Enabled`), and Entra ID
   now says a kind of every identity, not of a managed identity alone; what
   only Entra ID says
   keeps `Entra_`, and what only AWS says takes `AWS_IAM_`. The next identity
   source writes the shared fields and adds its own.
3. The source is switched on as a product of its own, `aws_identity`, beside
   `identity`. A shared field is needed while either product is on, and the
   sync writes and empties it while either source's flag is on. The identity
   use case (`UC-19`) is wanted with either product and names the report that
   reads only shared fields; each product adds the reports, the viewpoint, the
   alerts and the charts of what only it says. With one source on, the
   blueprint and the readiness audit ask for nothing of the other: with
   `aws_identity` off, for any set of the other products, the blueprint and
   every workspace's requirement are what they were before this record, apart
   from the renamed fields. The identity workspace is asked for the source
   `AwsIam` and for the reference type of decision 13 only while the product
   is on, and the use case names the product only then.
4. It reads, from IAM: `GetAccountAuthorizationDetails`, filtered to users,
   roles, groups and the managed policies in use, 100 to a page, for at most
   2,000 pages or 500,000 records; and the credential report, by
   `GenerateCredentialReport` until it says `COMPLETE`, at most 15 times two
   seconds apart, then `GetCredentialReport`, of at most 64 MiB. The account's
   ID is read from STS `GetCallerIdentity`, which needs no permission. IAM is
   one service for the whole account, so the region chooses only the endpoint.
   Every call is a read; AWS classes none of the three actions as a write.
   Both clients are built with a connect timeout of 10 seconds, a read
   timeout of 60 and at most four attempts in the SDK's standard retry mode,
   where the SDK's own defaults wait a minute to connect.
5. The authorization details are read whole or the source fails for the run,
   naming `iam:GetAccountAuthorizationDetails` when the answer is a refusal: a
   tree of half the account's roles would read as the others deleted. The
   credential report is optional: a refusal, a report that is not ready in
   time and a report that cannot be parsed each give one warning, and every
   user then says `Not reported` for its credentials, its console access and
   its activity. A denied read never fails the run of the other sources. A
   row of the report is a user's only when its `arn` column is the user's ARN
   from the authorization details (for the root user, the account's root ARN),
   its `user` column is the user's name and it has the header's number of
   columns. IAM lets a user name hold a comma, and whether the report quotes
   such a name was not seen: a row with another number of columns, and a user
   or an ARN the report names twice, are nobody's, are counted in one warning
   without their text, and leave the user they were for `Not reported`. IAM
   keeps a report four hours, so the users' credential fields are as of the
   time the report was made, which the account's node carries in
   `AWS_IAM_Credential_Report_Time`.
6. Of each managed policy only the default version is kept, the one in force.
   Of an access key the slot it has in the report (1 or 2), whether it is
   active, when it was made and when and where it was last used are kept; its
   ID is not in the report and is not read from elsewhere. Of a trust policy
   the principals and whether a condition asks for an external ID are kept; the
   external ID is not. Of the tags the dog-tag is read, and whether an `owner`
   or `owner_email` tag is set; no tag value but the dog-tag's is kept.
7. The tree is the account (`AwsIamAccount`, type `Identity Tenant`), and under
   it each role (`AwsIamRole`, `IAM Role`), the root user and each user
   (`AwsIamUser`, `IAM User`). A role's ID is the account and the part of its
   ARN that names it. A user's ID, and that of a role whose name holds a mail
   address, is the account and IAM's unique ID of it (`AIDA...`, `AROA...`), so
   the ID names no person. A role or user of the account that a role's trust
   policy names is connected to that role. A record without an ARN fails the
   read: an identity is never left out of a tree that is then pushed.
8. `Identity_Privilege` is worked out from the `Allow` statements of the
   policies an identity holds: its inline policies, its attached managed
   policies and, for a user, those of its groups. A statement's resource is
   one named resource only when the part of its ARN that names it holds no
   wildcard. A wildcard there is either every resource, or every one of a
   kind (`*`, `role/*`, `role/?*`, `r*`, `*/*`, and any pattern that is no
   whole ARN, such as `arn:aws:*`), or resources named by a wildcard
   (`role/app-*`, the objects of one bucket). A statement that names no
   resource, or every resource but some, reaches every resource. The status
   is `High privilege` when a statement allows:
   - on resources a wildcard names, of either kind: every action; every
     action but those it names (`NotAction`); every action of a service; or a
     sensitive action;
   - on every resource or every one of a kind: also a wildcard of actions
     that is not a read;
   - on one named user, role, group or policy of IAM: a sensitive action of
     IAM or STS, since a policy attached to one user or one role's trust
     rewritten gives access as it does on every one. The reason names the
     resource. Not so a user's own key, password, service-specific credential
     and second factor, allowed on the one user who holds the policy: they
     give that user nothing it has not, and the policy AWS documents for
     users to manage their own credentials is no high privilege. The data
     file marks those actions (`own_user`); a policy attached to the user's
     own self, or a boundary taken from it, is high as on any user.
   A resource is read a segment of its ARN at a time, as IAM matches one, and
   a wildcard may stand in any segment. A service segment that can match
   `iam` or `sts` (`*`, `ia*`, `?am`) names a resource of IAM, and what
   stands in the region is ignored, since no ARN of IAM has one. A role
   named with a wildcard in the account or the partition is no one role of
   the tree and is worth `High privilege`.
   A policy variable is given a value only where AWS documents one that is
   known here (IAM User Guide, "IAM policy elements: Variables and tags"):
   in a document of version `2012-10-17`, `${aws:username}` is the name and
   `${aws:userid}` the unique ID of the IAM user who holds the policy, by
   itself or through a group. For a role neither has the role's value (AWS
   gives `aws:username` no value for a role), any other variable depends on
   the request, and in a document of another version `${...}` is plain text:
   each of those is read as a wildcard, the most it can stand for.
   The sensitive actions are one data file,
   `src/ardoq_sync/connectors/aws_iam_sensitive_actions.json`: the
   well-documented ways to gain access, each spelled as AWS's Service
   Authorization Reference spells it and each with why it matters, which the
   reason shows. They are a policy attached or written, a new policy version,
   a boundary changed or taken away, a policy detached or deleted (which can
   take a deny away), a new key, password or service-specific credential, a
   second factor deactivated, a role made, changed or its trust rewritten, a
   federated provider changed, `iam:PassRole`, `sts:AssumeRole`, code run as
   a function's or an endpoint's role, and a secret's value read. An action
   that gains access only with `iam:PassRole` beside it (`ec2:RunInstances`,
   `lambda:CreateFunction`, `cloudformation:CreateStack`,
   `glue:CreateDevEndpoint`) is not listed, because `iam:PassRole` is. An
   action pattern is matched as IAM matches it, `*` for any run of characters
   and `?` for one, in bounded time; a form IAM would not take (`*:PassRole`,
   `i*:PassRole`, `**`) is read for what it would match.
   `sts:AssumeRole` or `iam:PassRole` on one named role is worth what that
   role is: the most that role and every role reached from it in the same way
   allow. Every role's worth is worked out once for the tree, in one pass
   over the roles and what they borrow that calls nothing recursively: roles
   that borrow each other in a ring are worth the same and are settled
   together, so the work grows with the roles and their borrowings, not with
   their product. A role that was not
   read, in this account or another, is worth `High privilege`, and one whose
   policies were not all read makes the status `Not reported` unless
   something is high.
   The file of sensitive actions is read at the first privilege that is
   judged, not when the module is imported: the AWS source and the run's
   manager import the module and never open the file, and a file that cannot
   be used fails the IAM source alone, with an error that names the file and
   what is wrong with it.
   It is `Broad read` for a wildcard of reads on every resource, `Standard`
   for anything narrower, `No permissions` when nothing is allowed, and
   `Not reported` when nothing read is high and something was read and not
   understood: a policy's text that was not returned, statements that are no
   list of objects, an `Effect` that is neither `Allow` nor `Deny`, a
   `Resource` or an `Action` that is neither a text nor a list of texts (an
   empty list, `null`, a number, a list of objects), or a resource that is
   neither `*` nor shaped as an ARN. A policy
   whose list of statements is empty allows nothing. The policy and the
   reason are in `Identity_High_Privilege`. The root user is always
   `High privilege`. A `Deny`, a condition, a permissions boundary and a
   service control policy are not weighed, so the status can be higher than
   what AWS would allow and is not lower; the boundary is named in
   `AWS_IAM_Permissions_Boundary`.
9. `AWS_IAM_Trust` is the most exposed principal a role's trust policy allows:
   `Any AWS principal`; `Federated, any identity of the provider`;
   `Any AWS principal, under a condition`; `Not reported`;
   `Another account without external ID`; `Another account`; `Federated`;
   `This account`; `AWS service`; or `No principal`. A web identity provider
   (an OpenID Connect provider, or one of the providers a trust policy names
   by domain) trusted with no condition on the token's subject lets whoever
   the provider signs in assume the role, so it is a value of its own, as
   loud as any principal and alerted on; for a provider named by domain a
   condition on the audience, the application or the identity pool counts
   too. A SAML provider is the estate's own directory. A condition counts,
   for the subject as for an external ID, only when a caller must meet it:
   `StringEquals`, `StringEqualsIgnoreCase` or `StringLike`, alone or with
   `ForAnyValue`, with a value that is more than wildcards (`*` and `?*`
   are met by any value). A negation,
   `Null`, `IfExists` and `ForAllValues` pass a request without the key, by
   AWS's description of them, and do not count. An `AWS` principal that is
   neither an account, an ARN nor the unique ID of a role or a user could not
   be read and makes the trust `Not reported` unless a louder value applies.
   A unique ID stands where the role or user it named was deleted, and IAM
   begins a role's with `AROA` and a user's with `AIDA` (IAM User Guide, "IAM
   identifiers"); capitals of any other beginning (`AKIA`, `ASIA`, `AGPA`,
   `ANPA`) name a key, a group or a policy, which no trust policy can name,
   and are not passed for a deleted principal of this account. A `Principal`
   that is neither `*` nor an object keyed by `AWS`, `Service` or
   `Federated`, each one text or a list of texts, is `Not reported` too: a
   bare ARN, a list, an empty object, another key, a value that is no text
   and a statement with no principal are never `No principal`. So is a
   statement whose `Effect` is neither `Allow` nor `Deny`, and a trust policy
   whose statements are not in a shape that is understood, while one with an
   empty list of statements, or with denials alone, trusts `No principal`. `AWS_IAM_Trusted` names each
   principal, and `AWS_IAM_Workloads` the kinds of workload the role is for
   (EC2 instances, Lambda functions, ECS tasks, EKS clusters, pods and
   service accounts), from the service and OIDC principals.
10. `Identity_Credential_Status` of a user is the most pressing of
    `Rotation overdue` (an active access key older than 90 days, the limit of
    the CIS AWS Foundations Benchmark), `Expired` and `Expires soon` (a
    password the account's policy makes lapse, within 30 days), `Valid` and
    `No credentials`; a role says `Managed by AWS`. `AWS_IAM_Console` is
    `Console with MFA`, `Console without MFA`, `No console access` or
    `Not reported`. `Identity_Activity` is `Unused` after 90 days; IAM reports a
    role's last use over the trailing 400 days. `AWS_IAM_Unused_Credentials`
    counts a user's password and active keys not used for 90 days. A row of
    the report that does not answer a column (`not_supported`, an empty or
    unreadable value where `true`, `false` or a date belongs) is not the user's
    every credential: what it shows is still said (a key that is overdue, a
    use that is recent), and nothing it cannot show is. Such a row gives no
    count, and `Not reported` where it would have said `Valid`,
    `No credentials`, `No console access`, `Console without MFA` or `Unused`.
    An active signing certificate whose date is missing is such a column too.
    A role whose record of last use is missing or unreadable says
    `Not reported`, not `No sign-in recorded`; a role that was never used
    comes with an empty record, as read live.
11. `Identity_Ownership` is `Owned` when the identity's dog-tag names an
    application or a technology product or an owner tag is set, `No owner`
    otherwise, `Not reported` when the record came without its tags, and
    `Not applicable` for the root user and for a role AWS manages.
    `Identity_Kind` says `AWS-managed role` only of a role under
    `/aws-service-role/` that a service alone may assume: only AWS creates a
    role there, and one there that anyone else may assume, or whose trust
    policy was not read, is read as the account's own. A role IAM Identity
    Center made for a permission set (under
    `/aws-reserved/sso.amazonaws.com/`) is a kind of its own,
    `IAM Identity Center role`: people administer the account through it with
    permissions the estate chose, so it has an owner and a privilege like any
    role and is in both reports. Any other role under `/aws-reserved/` is
    read as the account's, since it was not seen whether an account can make
    a role there. No type of the source is judged by the dog-tag rule: the
    ownerless are a field and a report, not a data-quality failure.
12. With the flag on, the AWS source writes `Runs_As_Identity` on each Lambda
    function (its `Role`), EKS cluster (`RoleArn`) and EC2 instance
    (`IamInstanceProfile`, as `instance-profile/<name>`). A role carries its
    ARN in `AWS_IAM_ARN` and its instance profiles in
    `AWS_IAM_Instance_Profiles`; both sides are kept to the same length
    (2,048 characters, the longest an ARN is). Switching the flag on, with
    the workspace of the identities set, changes two things in the AWS
    source's own tree; the flag alone, with no such workspace, makes no IAM
    source and changes nothing there. It lists EKS clusters, as it
    does for the Kubernetes links of ADR 0052, whichever of the two flags is
    on, so `AWS-EKS-Cluster` components appear and its reader needs
    `eks:ListClusters` and `eks:DescribeCluster` for this flag too. And each
    function, cluster and instance gains `Runs_As_Identity`; no other
    property of a resource changes.
    An instance's profile is read from EC2's own `DescribeInstances`, a page
    of a thousand instances at a time and at most a hundred pages a region,
    through a client with the timeouts and retries of the IAM clients. Cloud
    Control's listing is not known to return the profile (the account read
    live holds no instance), and its read of one instance needs eight
    permissions (`ec2:DescribeInstances`, `ec2:DescribeInstanceAttribute`,
    `ec2:DescribeInstanceCreditSpecifications`, `ec2:DescribeLaunchTemplates`,
    `ec2:DescribeNetworkInterfaces`, `ec2:DescribeVolumes`,
    `ssm:DescribeAssociation` and `ssm:ListAssociations`, by the type's own
    schema) and one request an instance, where `DescribeInstances` needs the
    one permission the listing already uses. The profile is kept beside the
    instance's properties, not among them. A read that fails, is refused or
    has more pages than are read never fails the AWS source: an instance EC2
    did not answer for keeps what it was listed with and says
    `Runs_As_Identity` is `Not reported`, one warning counts them, and while
    any resource says so no role is said to run nothing and no link is
    removed.
13. A role is linked to each resource of the AWS source's tree that runs as it
    (`src/ardoq_sync/sync/aws_iam_links.py`), with a reference of the numeric
    type `AWS_IAM_RESOURCE_REFERENCE_TYPE` (`awsIamResourceLink` in the
    parameter file, `Is Identity Of` in the blueprint) that the identity
    workspace's model holds and nothing else uses. The IAM tree is pushed
    after the AWS tree. The links are reconciled only in a run that pushed the
    AWS tree whole; a role whose list of instance profiles had no room for
    every profile, an ARN or a profile two roles answer to, a resource whose
    identity was not read (`Not reported`), and an identifier as long as the
    longest that is kept, which may be the beginning of a longer one and is
    written as `Not reported`, are unresolved, and an unresolved plan deletes
    no link. Each role says what
    became of it in `AWS_IAM_Resource_Link_Status` (`Linked`,
    `Found, no reference type`, `Not in inventory`,
    `AWS source not read this run`, `Not reported`) and names the applications
    of the resources found in `AWS_IAM_Resource_Applications`.
14. A user's node carries the user's name, as every identity source names a
    person's identity: the estate's owner chose names shown, the same in every
    cloud. One flag shared by every identity source,
    `feature.identity_hide_names.enabled` (off by default), replaces it: the
    node is then named by its kind and the first twelve characters of a digest
    of IAM's unique ID (`IAM user 4f2a9c1b07de`), its `AWS_IAM_ARN` is left out, and
    a trust policy that names a user says `this account's IAM user 4f2a9c1b07de`
    for a user of the account and `a user` for another account's. The whole
    unique ID, which names nobody, is kept in `AWS_IAM_Unique_ID` on every
    role and user, so an administrator finds the identity in the console from
    either name. The IDs of the nodes are the same either way, so the
    canonical model keeps one record of a user. Ardoq knows a component by
    its name, so a user's component carries a key in its description, a
    digest of the unique ID, and when the flag changes or a user is renamed
    the sync renames that same component in place
    (`src/ardoq_sync/sync/identity_rename.py`, audit event
    `ardoq.identity.renamed`): nothing is deleted, no orphan is marked and no
    name is logged. With the flag on, the account's node names the resource
    types that are people (`identity_person_types`, `AwsIamUser` alone), and
    only a component of one of them that the source owns, carries a key as
    the sync writes it and has no node, a user who has left, is given the
    label too. A key two components carry renames and removes neither
    (audit event `ardoq.identity.key_conflict`). The aligner's warning of
    orphaned components names, for every source and whatever the flags,
    only the components of the tree's own source that the tree no longer
    holds, where it named every component of the workspace the tree lacked:
    sources share a workspace, and another source's components may be
    people. With names hidden it counts them and names none. An identifier that holds an
    `@` is refused as a key; what IAM gives as a unique ID is used only when
    it is shaped as one, and a hash of the ARN stands for it otherwise, so
    the refusal cannot stop a read. Every source calls the same helpers for the name
    and the key, `person_name`, `stable_label` and `keyed_description` of
    `src/ardoq_sync/utils/identity_names.py`; with the flag on, Microsoft
    Entra ID's `Entra_Owners` is not written and the owners are still
    counted. With the flag on, nothing else on a user's node is a name the
    estate chose, since a group, a policy and a boundary are often named for
    the person: the user's groups are counted and not named, and its own and
    its groups' policies and its boundary are listed as `name hidden`, one of
    AWS's own managed policies keeping its name. A trust policy then names an
    assumed role without its session and a federated user as
    `a federated user`. A role is a workload's identity and keeps its name.
15. No mail address reaches a node, whatever the flag. A user name that is an
    address is shown as what stands before the `@`. Every text of every node
    (names, ARNs, policy names, group names, trusted principals, the dog-tag
    fields) is bounded, cleaned of control characters, of the format
    characters that hide or reorder text (a right-to-left override, a
    zero-width space) and of line and paragraph separators, and has each
    address, in any alphabet, replaced by `<address>` (`clean_node` of
    `src/ardoq_sync/connectors/identity_values.py`) before the tree is
    returned; `Runs_As_Identity` is cleaned the same way, so the two sides
    still match. A dog-tag's raw or invalid value has each address replaced
    for every source, in one pass over the whole value before it is cut
    (`redact_addresses` of `src/ardoq_sync/utils/dog_tag.py`). Text from
    IAM is bounded when it is read: 2,048 characters for an ARN or a policy
    element, 256 for anything else. An address is replaced whole however
    long its local part or its domain is, in one pass that reads each
    character once, and a text is cut to its limit after its addresses are
    replaced, so it is never longer than the limit and holds no part of an
    address the limit fell in.
16. Every list an identity carries has an entry for each thing it lists,
    repeats included, so it agrees with the count beside it
    (`Identity_Permission_Count` is the number of policies, and
    `Identity_Permissions` names each), and a list cut at fifty ends with
    `... and N more`, in every identity source.
17. A read that could not list a kind of component never removes what Ardoq
    holds of that kind, and never holds back the rest of the source. A
    connector names the component types it could not read
    (`SourceConnector.unread_resource_types`). Each whole read of such a
    kind is kept in a file of its own beside the run's state, with its
    digest in the state; a run that is refused the kind puts those nodes
    back in the tree, each with `Not read since <date>` in its description,
    and the tree is pushed, published and linked as usual
    (`src/ardoq_sync/sync/unread_kinds.py`). Where the last read cannot be
    used, the aligner spares the kind's components and has them say the
    same line (`aligner.orphans.spared`), and Bronze keeps the records it
    last held of the kind or, failing that, what it had of the source. The
    run's state holds the kind, since when, the day it was last read, what
    became of it (`carried`, `spared`, `withheld` or `absent`) and the
    count under `unread_kinds` until the kind is read again, with the audit
    event `sync.kind.unread`. The Entra ID source names its Conditional
    Access policies so when their listing is refused. The IAM source names none: its one
    required read returns every role and user or the source fails, and the
    optional credential report adds fields and removes no component.
18. A failed read is logged and raised with the SDK's error code alone, or the
    kind of the exception when it has none. The SDK's message names ARNs and
    endpoints, so it is neither logged nor chained to the error the run logs.

## Consequences

- One report lists the ownerless, the over-privileged and the unused
  identities of every cloud that is on. The price is a rename: a tenant that
  created `Entra_Ownership` and the other ten fields for ADR 0047 renames them
  in Ardoq, or the sync creates nothing and leaves the new names unwritten
  until they exist (the readiness audit names each).
- The reader of the AWS source needs three more actions, which the shipped
  least-privilege policy now holds in a statement of its own, beside the two
  cluster reads the flag also needs; `ReadOnlyAccess` and `SecurityAudit`
  hold all three. Without the first the source fails and says which; without
  the other two the roles are whole and the users say `Not reported`. A
  reader without `eks:ListClusters` and `eks:DescribeCluster` fails the AWS
  source's listing with this flag on, as it does with the Kubernetes links.
- With the flag on, the AWS source asks EC2 for the instances of each region
  it reads, a thousand a request, and `AWS-EKS-Cluster` components appear in
  its tree. A region whose `DescribeInstances` is refused leaves its
  instances saying `Not reported` and, for that run, every role's links as
  they are.
- A user who may only manage its own key, password and second factor is no
  longer `High privilege` for it. A role that holds the same policy text is,
  since `${aws:username}` has no value for a role and is read as a wildcard.
- The privilege rule errs upward. Every action of a service on the objects of
  one bucket, a sensitive action on one named role and a role that may be
  assumed but was not read are each `High privilege`; the reason says which,
  so a reviewer can set it aside.
- `GetAccountAuthorizationDetails` returns every version of every managed
  policy in use. An account with 21 policies answered 12.9 MB. The versions
  not in force are dropped as each page is read, and the bounds stop an
  answer that does not end.
- Privilege is a rule over what a policy's text allows, not what AWS would
  decide for a request. It can call an identity high that a boundary or a
  service control policy holds back, and it reads a condition as no limit.
  The reason is carried beside the status so that a reviewer sees why.
- The credential report describes a user's first two access keys and no
  service-specific credential. IAM allows two keys for each user, so none is
  missed; a service-specific credential is not seen.
- An ECS service's `Role` is its load balancer role, not what its tasks run
  as, and the inventory holds no task definition: a task role is seen from the
  role's side only, as a role `ecs-tasks.amazonaws.com` may assume.
- IAM Access Analyzer findings and an organisation's service control policies
  are not read. Access Analyzer needs an analyzer created in the account and
  its findings reach the model through Security Hub (ADR 0048); service
  control policies are readable only from the organisation's management
  account. ADR 0047 reads neither's counterpart.
- The account's alias is not read: it needs `iam:ListAccountAliases`, and the
  account's ID names it.
- A user made again under the same name is a new component, because IAM gives
  it a new unique ID; a role made again under the same name is the same one.
- The links need one more reference type in the identity workspace's model and
  its number in the settings. Without it the roles still say which resources
  were found (`Found, no reference type`) and no reference is written.
- Only functions, clusters and instances name what they run as, so
  `Not in inventory` says that none of those runs as the role, not that
  nothing does.
- `feature.identity_hide_names.enabled` is one flag for every identity
  source: an estate cannot hide the people of one cloud and show those of
  another. Changing it renames the components of IAM users in place, by the
  key in their descriptions; nothing is deleted.

## Note, 2026-12-22: what was not read is a field of the read report

This record names `SourceConnector.unread_resource_types`, an attribute a
connector set on itself. Since ADR 0066 it is the `unread_resource_types`
field of the `ReadReport` a connector states through `_state` and the run
reads from `read_report()` (`src/ardoq_sync/connectors/contract.py`). What
the field means, and what the run does with a kind it names, is as this
record says.
