# 0068. Cut a name between words and rename the component in place

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

ADR 0067 cut a field's text between two words, so that no part of a mail
address, a host name, an IP address or an account ID reaches a masked DEV or
QA environment (ADR 0061). It left names as they were. A component's name is
how Ardoq finds it: a tree is upserted by workspace and name. A node pushed
under a new name makes a new component, and the old one, with its references,
its history and whatever architects attached to it, ages out as an orphan.

ADR 0026 solved this for Lucidchart names (its note of 2026-12-22). A
connector states, by node ID, the name an earlier release gave a node, and the
run renames the component in place before it pushes
(`src/ardoq_sync/sync/cut_name_rename.py`). ADR 0066 made those names a field
of the connector's read report, `former_names`. Nothing in that mechanism
names a source.

## Decision

1. **A name longer than its limit is cut between two words**, at the last
   space that keeps it within the limit. Any Unicode space counts. A name
   within its limit is not changed by one character.
2. **A name is never empty.** One word longer than the limit names nothing,
   as an empty column does. The reader takes the next column it always read,
   then the identifier a record without a name always took.
3. **The component is renamed in place.** A connector that changes how it
   cuts a name states the former name of each node whose name changed,
   through `former_names` of its `ReadReport`. The run renames the component
   by its `_id`, in every environment, before it pushes. It is never deleted
   and made again.
4. **One source at a time.** ServiceNow is first, because the platform reads
   the CMDB first. The other sources follow, each on its own.
5. **Every field that repeats the name takes the name's cut**, so a record
   never shows two cuts of one name.
6. **The canonical match by name follows the displayed name.** See "The
   match by name" below. No second, old cut is kept for the canonical model.
7. **No flag, no setting, and for ServiceNow no SQL.** The rename runs
   whenever the model aligner is on, which is the default.

### How the rename works

1. The connector states `former_names`: node ID to the name an earlier
   release gave that node. ServiceNow builds them while it reads
   (`record_names` of `src/ardoq_sync/connectors/servicenow_records.py`) and
   states them at the end of the read. No record and no node carries one.
2. The aligner names a copy of the tree as that release named it, with
   duplicates qualified as a push qualifies them. So it knows the exact name
   each component was pushed under.
3. Each Ardoq environment renames the one component of the source that holds
   a former name. It does so only when exactly one component of that source
   holds it, no node is pushed under that name now, no other node carried it,
   and the new name is free.
4. A masked environment holds pseudonyms. It is handed each former name as a
   push would mask it, and also finds a component by the masking mark of its
   former name.
5. Otherwise nothing is renamed, marked or deleted for that node in that run.
   One warning and the audit event `ardoq.cut_names.kept` give the count,
   never a name. A new name that a component of another source, or one made
   by hand, already holds is no such case: the node is pushed under a
   qualified name, as always, and its component is renamed to that.
6. A rename that fails leaves the tree unpushed for the run, and the next run
   plans it again. Where the environment the run reads renamed a component
   and another environment did not, the old name is marked there and ages
   out as an orphan.
7. A second run finds no component under a former name and sends nothing.

### ServiceNow: the names changed

| Record | Columns read, in order | Limit | With no name |
|---|---|---|---|
| Business Application, every configuration item, capability, value stream and stage | `name` | 512 | `sys_id` |
| Technology Product, software model, AI product model and digital asset, hardware model and asset | `display_name`, `name` | 512 | `sys_id` |
| Software Entitlement | `display_name` | 512 | the entitlement's ID |
| SaaS Subscription | its product's name, else what the row displays | 200 | the product's reference |

Two different long names that are equal after the cut are told apart as two
records of one name always were: the push names each `<name> (<parent>)`, and
adds a digest of the node's ID where that is taken or too long.

### ServiceNow: the fields that repeat a name

| Field | Now |
|---|---|
| `technology_product` of a product | The product's name |
| The CMDB name stamped on a cloud resource | The item's name, so the new cut |
| The value stream a stage names | The stream's name, so the new cut |
| `capability_value_streams` of a capability | The names of the streams of the stages it enables, so the new cut of each |
| An entry of `eol_software` | Its whole words within 200 characters; one longer word is left out |
| The shadow AI keyword test | A keyword is a whole word of the product's name (512), or of what was displayed for it where a word is left out of the name; the start of a longer word a cut ended is not one |
| `source_product_name`, the text sent to be cleansed | **Unchanged.** What is sent is cut from this text, between words since the note of 2026-12-23 on the names sent to be cleansed |

### The match by name

The canonical model joins records of two sources that have one type and one
name (`EXACT_CLEANSED_NAME_TYPE` in
`src/ardoq_sync/canonical/identity_keys.py`, on by default). An operator may
also switch on `FUZZY_NAME_REGION`, which scores how alike two names are.

- **When it changes.** Only for a name longer than its limit whose cut fell
  inside a word. That record's match key was its type and its first 512
  characters; it is now its type and the whole words within 512, or its type
  and its identifier for one over-long word. A fuzzy score moves by the
  characters the name lost.
- **Why this is accepted.** The match follows the name the record shows. It
  changes in the same way when somebody edits the name in ServiceNow.
- **A record matched to nothing keeps its enterprise ID.** The crosswalk is
  kept by source and record ID.
- **A record that was matched to another source's record only through the
  former name** leaves that entity on the next canonical run. One of the two
  keeps the entity's ID: the record whose key the ID was made from, which is
  the one whose `source:record_id` sorts first. The other takes the ID made
  from its own key. One `SPLIT` event with reason `KEY_REMOVED` is appended
  to `entity_merge_history`. The crosswalk row of the record that left is
  updated, never deleted. The entity that kept the ID no longer takes
  attributes from the record that left, and that record gets a canonical row
  of its own. A run after that changes nothing more.
- **How likely.** Another source would have to hold a record of the same
  type whose whole name is the 512-character prefix, cut inside a word. No
  other connector cuts a name at 512.

**Before upgrading**, count the records this could touch. Replace
`<catalog>` with the deployment's catalog; the schema names are the defaults.

```sql
SELECT count(DISTINCT c.source_record_id) AS records_to_review
FROM `<catalog>`.`02_silver_cleansed`.`servicenow_clean` c
JOIN `<catalog>`.`03_silver_canonical`.`entity_xref` x
  ON x.source_system = c.source_system
 AND x.source_record_id = c.source_record_id
WHERE length(c.natural_name) >= 512
  AND x.enterprise_entity_id IN (
    SELECT enterprise_entity_id
    FROM `<catalog>`.`03_silver_canonical`.`entity_xref`
    GROUP BY enterprise_entity_id
    HAVING count(*) > 1
  )
```

Zero means no entity changes. A SaaS Subscription's name is cut at 200: run
the query again with 200 if subscriptions are read. The query was written
from the table definitions and was not run against a warehouse.

### How to cut a name in another source

1. Cut with `words_within` of `src/ardoq_sync/utils/text.py`, and decide what
   the name is when nothing is left. It cannot be empty.
2. Keep the old cut as one small function, named for what it is, and use it
   only to state the former name.
3. State `former_names` once for each read, with
   `self._state(former_names=...)`, by node ID. State none at the start of
   the read.
4. Find every place the name is a key, as "Consequences" lists them for
   ServiceNow, before changing it. If a key other than the displayed name
   and the match by name would change, that is a decision of its own.

## Consequences

- A masked environment is sent the whole of a value in a ServiceNow name or
  none of it. `tests/test_servicenow_name_cuts.py` holds it for a host name,
  a mail address and an IP address, in an environment of real names, a
  masked primary and a masked secondary.
- **One ServiceNow name was still cut inside a word when this was decided:
  the title of discovered software** (cut between words since the note of
  2026-12-23 on the names sent to be cleansed). It was the product's or the publisher's name as `clean` of
  `src/ardoq_sync/entrio/names.py` cuts it, at 256 characters, and the type
  is masked as text, so a part of a value the cut fell in stays readable in
  a masked environment. The node's ID is a hash of that name, so another cut
  makes another node. It changes with the names sent to be cleansed, below,
  and a test pins the cut as it is until then.
- A name over its limit is a few characters shorter than before.
- A record whose name is one word longer than the limit is called by its
  identifier.
- Nothing else is keyed by the name: record and node IDs, relationships, the
  rows of Unity Catalog, the crosswalk and the CMDB-first match are by
  identifier, and no view joins or groups by a record's name.
- A keyword past character 200 of a product's name now marks its
  subscription as a shadow AI candidate. A keyword found before is found
  now, also inside a word the name leaves out: the test reads what was
  displayed for the product as well as the name, up to 512 characters,
  without the word a cut at 512 may have ended in. The one case that is lost
  is a false one: a longer word the old cut at 200 ended exactly as a
  keyword (`gptzilla` cut to `gpt`) no longer marks the product. And a
  product that an AI Control Tower record names by a name longer than 200
  characters is no longer marked: it is looked for among those records by
  all of its name, where the subscription's shorter name never matched.
- With the model aligner switched off nothing is renamed, and a node under a
  new name makes a second component. That was already so for Lucidchart.
- Whether a live Ardoq tenant trims a name that ends in a space was not
  verified. The outcome is one component either way: untrimmed, the rename
  finds it under the former name; trimmed, the push finds it under the new
  one.
- The former names, `name_cut_inside_a_word` and the rename can be removed
  once no deployment logs `ardoq.cut_names.renamed` or `ardoq.cut_names.kept`
  in a full run, as ADR 0026 says of Lucidchart's.

### Still to do, each on its own

| Names | Where | Note |
|---|---|---|
| A security finding's title and the resource in its name | `src/ardoq_sync/security_findings/model.py` | 200 and 100 |
| A messaging resource's name | `src/ardoq_sync/messaging/rules.py` | 256 |
| IriusRisk names | `src/ardoq_sync/connectors/iriusrisk.py` | 250 with three dots |
| Identity names | `src/ardoq_sync/connectors/identity_values.py`, `src/ardoq_sync/connectors/oci_identity_facts.py`, `src/ardoq_sync/connectors/gcp_identity_facts.py`, `src/ardoq_sync/utils/identity_names.py` | 256 |
| An Ansible inventory's name | `src/ardoq_sync/connectors/ansible.py` | 256 |
| The names sent to be cleansed, and with them the title of discovered software | `clean` of `src/ardoq_sync/entrio/names.py`; `_Title.record` of `src/ardoq_sync/connectors/servicenow_names.py` | 256. Hashed into the key an answer is found by, and the title's node ID is a hash of the name: a decision of its own |
| The vendor of a ServiceNow AI product model and of a hardware model | `src/ardoq_sync/connectors/servicenow_ai.py`, `src/ardoq_sync/connectors/servicenow_ham.py` | 200. A name, not a text: it feeds `source_vendor_name`, the key names are normalised by (`src/ardoq_sync/connectors/servicenow_names.py`), so it waits for the same decision |
| A hosting site and unit | `src/ardoq_sync/connectors/active_placement.py`, `src/ardoq_sync/canonical/site_rotation_views.py` | Python and SQL together, with a run against a warehouse |

The digest of a duplicate name (`with_digest` of `src/ardoq_sync/models.py`)
is a separate decision. Jira names and a ROSA cluster's name are not cut.

**Note of 2026-12-22.** The digest of a duplicate name is decided in ADR
0069: it is cut between two words, and a component under the old form is
renamed in place. The name of a messaging entity that a reader builds with a
digest (`src/ardoq_sync/messaging/azure_reader.py`) is a name as read; it
keeps its cut and changes with the messaging names in the table above.

## Alternatives considered

- **Push under the new name and let the old component age out.** It loses
  the component's references, its history and what architects attached.
- **Keep the old cut for the canonical model.** No match key would change,
  but Unity Catalog would keep the part of a value, and one record would
  have two names.
- **A flag.** ADR 0026 and ADR 0067 made the same correction without one.
- **Raise the limit.** A longer limit moves the cut; it does not remove it.

## Note, 2026-12-22: security findings

A security finding is named `<title> on <resource>`. Both parts are now cut
between words, and the component is renamed in place.

| Part | Limit | With one word longer than the limit |
|---|---|---|
| The title | 200 | No title: the finding is called by its ID, as one without a title. An ID longer than 200 characters is cut at 200, as before |
| The resource's name | 100 | Left out: the name is the title and a digest of the node's ID in brackets, so it is never another finding's |

- **No ID changes.** A finding's node ID is its resource's node ID and a
  digest of the finding's own ID. The name is not in it.
- **A finding component has an owner of its own**, `<cloud> security
  findings` (ADR 0048). The rename looked for a component under the node's
  source and found none of these. It now looks under the owner the type is
  pushed for (`under_their_owners` of `src/ardoq_sync/sync/client.py`).
  Without that, the old component was left and a second one made.
- **A run that replaces the findings whole deletes none of them.** The rename
  runs before the push, so the component is in the tree under its new name.
- **Several readers name one tree.** The cloud's connector states no former
  name at the start of a read, and each reader adds its own
  (`_state_more_former_names` of `src/ardoq_sync/connectors/base.py`).
- **The canonical match is not touched.** A finding is matched to nothing.
  The Gold view shows the new name and joins by record ID. No SQL changes.
- **Which of two copies of one finding is kept** is decided, in a tie of
  severity and time, by the title that sorts first. The titles are compared
  as a release before this one cut them, at 200 characters, so the copy kept
  is the one that release kept and the former name is one it pushed.
- **A finding on a resource the same run renames** was pushed under the
  resource's former name. The connector hands the findings the former names
  its read stated so far, and a finding's former name ends with that one,
  cut at 100 characters as it was.
- **A former name a masked environment shows as it shows the name now**
  needs no rename there. A former name that ended in the space the cut fell
  after is such a one where another node is named as the value masking
  replaces: masked, the two are one text. The environment that holds real
  names renames; the masked one says which former names it had no need to
  rename (`needless_renames` of `src/ardoq_sync/sync/masked_client.py`),
  and no mark is made of them. Before, the old name was marked in the
  primary, a mark no component stood under, which ran out within a month
  and deleted nothing.

The first two rows of "Still to do" are done.

## Note, 2026-12-22: messaging resources

Two messaging names are now cut between words, and their components renamed
in place.

| Name | Limit | Where no word ends within the limit |
|---|---|---|
| The name an AWS document gives a resource | 256 | No name: the resource is named as any other AWS resource, by the first name property of its document, else its identifier, whole |
| What an Azure namespace holds, `<above>/<listing>/<name>`, ended with a digest of the resource's ID when it is long | 250 | `<above>/<listing>` and the digest; the listing and the digest where that does not fit |

- **No ID changes.** An AWS node ID is made of the region, the type and the
  document's identifier. An Azure node ID is made of a digest of the resource
  ID, which is built from the name as the source gave it, uncut.
- **Azure allows no space in these names**, so a long one is one word. The
  steps above it are kept whole instead of half of it; the digest of its ID,
  the same as before, still tells two resources apart.
- **What is under a renamed resource is renamed too**, because it is named
  after it. Its former name is built on the former name above it, so each is
  the name the earlier release pushed.
- **A field of another node that names the resource says its new name.** It
  is a copy; no key is made of it.
- **The canonical match by type and name follows the name as displayed**, as
  decided above for every source. A name that ends with a digest of one
  resource's ID is shared with no other record. An AWS key changes only for
  a name longer than 256 characters that was cut inside a word; a record
  matched to another only through that former name leaves the entity on the
  next canonical run, as described above. No SQL changes.
- **Before upgrading**, count the AWS records this could touch with the
  query of "The match by name" above, reading
  `02_silver_cleansed`.`aws_clean` in place of `servicenow_clean` and
  `length(c.natural_name) >= 256` in place of 512. Zero means no entity
  changes. Azure needs no count: a name that was cut ends with a digest of
  its own resource's ID before and after, so it matched no other record's.
  The query was not run against a warehouse.
- **A finding on a renamed messaging resource is renamed with it.** It was
  pushed as `<title> on <the resource's former name>`; the connector hands
  the findings the former names of the read, so it is found under that name.
- **In a masked environment** a name kept as text and longer than 250
  characters is shown as a pseudonym. An AWS name cut at 256 was one; cut to
  250 characters or fewer it is shown as its words, each value in it replaced
  whole. The part of a value the old cut left was readable in a real-name
  environment and in the fields that repeat the name.
- **The former name is written out where it is read**, not asked of the
  function that ends a name with a digest: that function may come to cut
  otherwise, and a former name must stay what was pushed.
- A GCP or an OCI messaging resource is named by the cloud's own reader and
  was never cut here.

The row "A messaging resource's name" of "Still to do" is done.

## Note, 2026-12-23: IriusRisk names

An IriusRisk project is named by its name, a component `<name> (<project>)`,
a threat or a countermeasure `<name> (<component>, <project>)`. A text longer
than 250 characters was cut at 247 and ended with three dots. It now ends at
the last space within 247 characters, still with the three dots, and the
component is renamed in place.

- **A name whose first word is too long** is made with the source's
  identifier in place of the name (a project's reference; the ID of a
  component, a threat or a countermeasure), with the same component and
  project. It is what names a node the source gave no name. The three dots
  alone would be the name of every such node.
- **No ID changes.** Each node ID is a fixed prefix and the ID IriusRisk
  gives.
- **This cut was readable in a masked environment.** Every IriusRisk type is
  read as text, and a name of 250 characters is shown as text, so the part of
  a host name or an address before the three dots was shown as it was.
- **A threat carries its component's and project's names uncut**, and the
  whole text is cut once. No former name depends on another node's.
- **The catalogue of threat models is not touched**: it holds each project's
  name uncut, and its identity is that name.
- **A link from an architecture element** holds the component's node and
  finds the component by the node's name after the tree was pushed. The
  canonical key of a threat model is made of references, not of names. The
  match by type and name follows the name as displayed. No SQL changes.
- **Before upgrading**, count the records whose match could change with the
  query of "The match by name" above, reading
  `02_silver_cleansed`.`iriusrisk_clean` in place of `servicenow_clean` and
  `length(c.natural_name) = 250` in place of `>= 512`: a name that was cut
  is exactly 250 characters long, three dots included. Zero means no entity
  changes. A record of a class that is matched to nothing gives no key and
  is not counted. The query was not run against a warehouse.
- **The library is not named here**: its threats, weaknesses and
  countermeasures are named by their names, uncut by the connector.

The row "IriusRisk names" of "Still to do" is done.

## Note, 2026-12-23: identity names

The name a source gives an identity is now cut between words at 256
characters, and the component renamed in place: an AWS IAM role and user; an
Entra application, service principal, API and Conditional Access policy; an
OCI user, group, dynamic group, policy and identity domain.

- **A reader for names stands beside the reader for texts.** `text_of` also
  reads identifiers and the texts keys are made of, and is not changed.
- **A name of one word too long** is replaced by what names a node the
  source gave no name: the end of a role's ARN, an Entra object's
  application ID or own ID, an OCID, a user's stable label.
- **No ID changes** in these three sources.
- **A user states its former name and is renamed once.** Its component
  carries a key and is renamed by it (ADR 0056). The former name is stated
  all the same: a role, a group or a domain that the earlier release cut to
  the same 256 characters was told apart from the user in Ardoq, and the
  name it was pushed under is only known with the user's. The rename from a
  former name passes over a component the rename by key made in the same
  run (`plan_cut_name_renames`, `moved`), so the user's is not sent twice.
  With names hidden a user's name is its label before and after, and none
  is stated.
- **A kind carried from its last read** (a listing refused on the first run
  after the upgrade, `src/ardoq_sync/sync/unread_kinds.py`) is in that
  run's tree under its former name,
  beside namesakes that are renamed, and is pushed without what told them
  apart. The run that lists the kind again looks a second time, under the
  former name as the connector stated it, for each node no component is
  under yet (`with_stated_former_names`). A component under that name that
  carries an orphan mark is passed over: an earlier run gave it up when a
  namesake appeared and both took a name of their own, and a third
  namesake does not take it over with its references and what was set on
  it by hand; it ages out as it was going to. In a masked environment the
  mark is found under any name the component may be held by. A mark does
  not say why it was made, so the same holds for a component marked only
  because its node was away for one whole read: a kind carried at the
  upgrade and pushed under its former name, whose node is then absent from
  one read and listed again, gets a new component, and the marked one ages
  out after its days of grace with its references and what was set on it
  by hand. Nothing the run holds tells the two apart: a node carried from
  its last read states no former name, so a namesake that is carried
  cannot be seen beside the one that asks. Where the
  second rename fails nothing is pushed, as for the first. Two limits stay, both of how
  namesakes are told apart, which is not this record's subject: where
  exactly two nodes shared the name, both are under a name neither run can
  tell from the other's, and each gets a second component while the old
  ones age out as orphans; and where a kind is neither listed nor carried,
  the namesake that is left is pushed unqualified and gets a second
  component, as it does on a release before this one. A third is of names
  the cut makes namesakes: two names over the limit, of different kinds,
  that differ only after the last space within 256 characters were not
  namesakes before and are now, so where one kind is carried or left out on
  the run of the upgrade the node listed is renamed unqualified, and when
  the other kind is listed again both take a digest: the first gets a
  second component and its old one ages out.
- **A policy or a group without a name is left out** of the field that
  lists policies or groups by name, as before. Only a name of one word too
  long is listed by its ID.
- **Copies follow the name**: the Conditional Access policies listed on a
  service principal, the API a permission names, the groups listed on an
  OCI user. **Texts a key is made of keep theirs**: an OCI group's name
  where a statement names it, an AWS user's name for a policy variable and
  the credential report.
- **The tenant's and the tenancy's own names**, the roots, keep their cut.
- **In a masked environment** these names were pseudonyms already: a name
  of 256 characters is longer than a component's may be. The gain there is
  in the fields that repeat a name; the name itself gains where names are
  real.
- **Google Cloud's identity names are left as they are in this change.**
  An account is named by its mail address, one word, and its node ID is
  made of the same text, so a changed cut would change the ID: the
  component would age out as an orphan and be made again. An address is at
  most 254 characters by its own rule; the limit of 256 is not reached by
  a real one. The options that stay open: leave it; read the address once
  for the ID and once, between words, for the name; or key the node by
  Google's unique ID, which changes every account's ID once.
- **Before upgrading**, count the records whose match by type and name
  could change with the query of "The match by name" above, reading
  `awsiam_clean`, `entraid_clean` or `ociidentity_clean` of
  `02_silver_cleansed` in place of `servicenow_clean` and
  `length(c.natural_name) >= 256` in place of 512. Zero means no entity
  changes. The query was not run against a warehouse.
- **An AWS IAM name is cleaned after it is cut.** Cleaning replaces a mail
  address by a longer word, so a name of 256 characters that holds one can
  pass the limit again and be cut at it. AWS allows 64 characters for a
  role's or a user's name, so this is not reached; it is left as it is.
- **A masked environment may be sent one rename more than a real one.** A
  policy's name is kept as text there, and the names of the other nodes are
  replaced inside it (ADR 0061). When one of those names changes, the
  policy's masked name changes with it and its component is renamed where
  it stands, by its mark, as on any run in which a name inside a text
  changes.
- **A former name that ended in a space** is another name to the upsert,
  which finds a component by its exact name, so it is renamed as any other
  where names are real. A masked environment may show it as it shows the
  name now, and then has nothing to rename; no mark is made of it there or
  beside a primary that renamed (the note on security findings says how).
  Held by tests in the three kinds of environment.
- AWS allows 64 characters for these names and OCI 100, so the cut can only
  fall in an Entra display name, an OCI domain's display name, or a text a
  source returns against its own rule.

The row "Identity names" of "Still to do" is done for AWS IAM, Entra ID and
OCI. Google Cloud is left as it is in this change.

## Note, 2026-12-23: the Ansible inventory's name

The name AWX gives an inventory names the group its hosts and job templates
stand under. Longer than 256 characters it now ends at the last space within
them, and the group is renamed in place. A name of one longer word is no
name: the group is called `Inventory Group <number>`, as one AWX gave no
name. The node ID is made of the inventory's number and does not change. No
field repeats the name. An Ansible name is masked whole, so a masked
environment showed a pseudonym before and shows one now; the name gains
where names are real. A host's and a job template's names are not cut by
the connector. No SQL changes.

The canonical match by type and name follows the name as displayed. Before
upgrading, count the records whose match could change with the query of "The
match by name" above, reading `02_silver_cleansed`.`ansible_clean` in place
of `servicenow_clean` and `length(c.natural_name) >= 256` in place of 512.
Zero means no entity changes. The query was not run against a warehouse.

The row "An Ansible inventory's name" of "Still to do" is done.

## Note, 2026-12-23: the names sent to be cleansed, a discovered title and a vendor

The owner decided that the keys follow the cut, as the match by name does.
A name ServiceNow holds is sent to be cleansed, shown and keyed as its whole
words within 256 characters (`sent_name` of `src/ardoq_sync/entrio/names.py`):
an application's and a product's vendor and name, a discovered title's
publisher and product, and a vendor's name where no normalised one is known.
One word longer than the limit is cut at the limit, as before. A name
within the limit is sent, shown and keyed as before, to the character. A
key changes only for a name whose cut fell inside a word. One thing changes
for every discovered title over 256 characters, also a title of one long
word and one whose cut fell between two words: its `source_product_name`
and `source_vendor_name` hold the text up to 512 characters where they held
the first 256. That is a field update in Ardoq and another value in Bronze
and in `vw_name_normalisation`, where the two are plain columns: nothing
there bounds or masks them. Its name, its key and its IDs stay as they were.

### What follows the name, and how nothing is lost

| What | For a name whose cut fell inside a word |
|---|---|
| The key of an answer, which is also the row's ID in the portfolio file | Another key: the digest of the whole words |
| The answer kept under the former key | Read for the record from the first run on, and written under the new key by the first run that ends its exchange, with its status, the day it was first given, the day it was confirmed, Entrio's ID and whether it was handed over. No history entry says the name gained an answer |
| An override written for the name | The file takes no name longer than 256 characters, so it was written with the cut: still read, under the former key. One written for the whole words wins |
| The row Entrio holds | Under the name as it was handed over, until the operator hands Entrio the portfolio file again, which now holds the whole words. Until then that row answers: it is looked for under both names, asked for under both keys where the whole answer is too large to read, and its ID is read by either. A row under the name as it is sent now wins |
| A discovered title | Named by its whole words. Its record ID and node ID, made of the key, are new. Its component is found by its former name and renamed in place: same `_id`, references and fields kept, nothing deleted |
| A vendor named as ServiceNow names it | The same: a new node ID, the component renamed in place |
| `source_vendor_name` and `source_product_name` | The text as ServiceNow holds it, on one line, up to 512 characters. An application's and a product's always were; a title's held the first 256 characters |
| A correction to ServiceNow | None is planned only because a name is cut otherwise |

The former names are made in each run from the text the names are cut from;
nothing is stored to find an old key by. There is no day after which the
former key is no longer read.

`clean` is not changed. It still reads what Entrio or an override answers
with. Such a name is compared with the one kept, is part of a correction's
digest and, as a vendor's normalised name, is made into a node ID; cut
otherwise it would report an answer as changed and send a correction again.
A name Entrio gives is therefore still cut at 256 characters, whatever
stands there.

### Two records whose names are one text as sent

Two applications or two products whose different names are the same text
once each is cut at the limit share one key. They differ inside the word
the limit falls in, or only beyond 256 characters. What Entrio or an
override says of that text is said of neither record, so:

- Neither record is given the answer: no normalised name, no Entrio ID, no
  date of Entrio's and no vendor profile. Each says `Not reported` in
  `Name_Match_Status`, and in `Name_Match_Reason` the text `Ambiguous: the
  name as sent is also the name of another record`.
- No correction is planned or sent to ServiceNow for them.
- The same holds for the records of two vendors whose names are one text as
  sent, whatever their products: the vendor's answer names neither.
- The run counts them: a warning with the count, and the audit event
  `entrio.names.ambiguous` with `records` and `names`. No name is logged.
- An override written for that text is not applied either. It is one
  entry under one key, and nothing says which of the two records it was
  written for, so the records say `Not reported` with the same reason as
  for an answer of Entrio's. To have an override or Entrio's answer apply,
  change one of the two names in ServiceNow so that their whole words
  within 256 characters differ: from the next run each has a key of its
  own. An override that would win over this and apply to every record that
  shares the key is not built.
- The text is still one row of the portfolio, handed over once. No answer
  is kept under its key while more than one name stands behind it, in the
  portfolio view or among the records stamped in the run, and none is
  carried to it from a key under which a release before this one kept one
  of the names: only whether the text was handed over is kept. An answer
  the key held before the second name came is dropped, and the answer
  history has an entry for that day. When one name is left again its
  answer comes back as a new one: `Name_Answered_On` is the day it came
  back, and the day the answer was first given before is lost.
- In the first run in which one name is left, its record has no answer
  yet: it says `Sent` or `Not sent`, and no correction is planned. The end
  of that run reads Entrio's row for the name left, under the name as it
  is sent or as the release before sent it, and the record has that answer
  from the next run on. The record is never given, and ServiceNow is never
  sent, what was kept for the name that went, whichever of the two goes,
  and the history holds the answer the name gained and no change from one
  name's answer to the other's.
- Names are compared whole, on one line, whatever their case, as far as the
  reader kept them: 512 characters. Two names that differ only beyond that
  are not told apart.

**This changes what releases before this one did.** They cut every name at
256 characters, so two names alike in their first 256 characters shared a
key then too: the second record was given the first one's answer, and with
the write-back applying, that answer was sent to ServiceNow for both. Such
records now say `Not reported` and are sent nothing. A value written to
ServiceNow before is not taken back.

Discovered titles are joined before they are stamped: the discovery models
whose publisher and product are one text as sent are one title, as models
alike in their first 256 characters always were. A title is never corrected
in ServiceNow. The title shows the names of the model read first, in
`sys_id` order.

### A long title whose whole words are another title's name

A title over the limit whose whole words are exactly another title's name
is one title with it now, under the node ID the shorter one had. Its
component is the shorter title's, so no former name is stated: a rename
onto a name that is held would be refused in every run. The component the
longer title had under its cut name belongs to no node any more and is
removed as any component nothing reads is, after its days of grace. This is
so whichever model is read first. Of several former names of one title the
first in the order of their text is stated, whatever the read order.

### Going back a release

The release before this one finds an answer only under the key of the name
cut at 256 characters. Run after one run of this release, it finds no
answer for a name whose key moved: the record shows none for that run, the
name is answered again where Entrio is asked, and the answer comes back
with a new first day and a history entry that says it was gained. Nothing in Ardoq is deleted by
it; a title and a vendor are pushed under their cut names again as new
components, and those under the whole words age out.

### The answer history

The history of a name's answers (`entrio_name_answer_history`, at most five
entries for a name, at most 730 days) is kept by key. For a name whose key
moved, the entries written before stay under the former key until they are
730 days old, and the new key starts with none. The answer itself is
carried, so no entry is written for the move.

### A step that adds nodes states their former names to the run

A vendor is added to ServiceNow's tree by a step of the run, after the
connector's read. The step notes the vendors' former names on the run
(`AddedFormerNames` of `src/ardoq_sync/sync/tree_step.py`), by source, and
the push takes them with those the read stated. A step never writes into a
connector's read report.

### The canonical model

An application and a product keep their record ID, so nothing of theirs
changes. A discovered title's record ID is made of its names: for a title
whose cut fell inside a word the crosswalk gains a row for the new ID, with
an enterprise ID made from its own key, and the row of the former ID is left
as it is. No event is written for it. A vendor is in Ardoq alone.

**Before upgrading**, count the names this touches. Replace `<catalog>` with
the deployment's catalog; the schema name is the default.

```sql
SELECT name_kind, count(*) AS names_to_review
FROM `<catalog>`.`04_gold_architecture`.`vw_name_normalisation`
WHERE length(source_vendor_name) >= 256
   OR length(source_product_name) >= 256
GROUP BY name_kind
```

Zero rows mean nothing changes. A row of kind `discovery` is a title whose
node ID and enterprise ID may change; the others are names whose answer key
may. The query counts every name at or over the limit, also one word too
long and one whose cut fell between two words, which do not change. It was
written from the view's definition and was not run against a warehouse.

### Stated limits

- Two names that differ only inside the word the limit falls in were two
  and are one: one row of the portfolio, one title, one vendor. The answer
  of the first, in the order of their text, is kept and the other is not
  written again; the records of the two names are given neither, as said
  above. Of two titles' or two vendors' components one is renamed and the
  other ages out as an orphan after its days of grace. Such names share
  about their first 250 characters.
- A name the limit falls just after a space of was kept with that space. It
  is sent without it; its key is the same.
- Entrio was read from a test double. Whether a tenant keeps a row under a
  name a later portfolio no longer holds was not verified.

The row "The names sent to be cleansed, and with them the title of
discovered software" of "Still to do" is done.

## Note, 2026-12-23: the vendor of an AI product model; a hardware model's is left

"Still to do" said that the vendor of an AI product model and of a hardware
model feeds `source_vendor_name`, the key names are normalised by. It does
not: only a business application, a technology product and a discovered
title are given that field. Both models are given `vendor` alone.

- **An AI product model's vendor** is a field and nothing else. Longer than
  200 characters it now ends at the last space within them; one longer word
  is cut at the limit as before. The field is updated where the component
  stands. No name, node ID or key changes.
- **A hardware model's vendor is left as it is in this change.** The
  product reference (`src/ardoq_sync/architecture/product_reference.py`)
  names a vendor's node by this text and makes that node's ID and the
  hardware product's ID of it. It reads the hardware model as it is pushed
  and is not told what the vendor was called before, so it could not state
  a former name: with a changed cut the vendor's component would age out
  as an orphan and be made again. It stays cut at 200 characters, whatever
  stands there. A manufacturer's display name over 200 characters is not
  expected. The options that stay open: leave it; carry the former text to
  the product reference and rename the vendor's component in place; or key
  the vendor by the manufacturer's identifier, which changes every
  hardware vendor's node ID once.
- **Only the vendor is cut as a name.** An AI product model's number,
  version, CPE and two counts hold one identifier each and are cut at their
  limit as before; a test holds each to it.

No SQL changes.

## Note, 2026-12-23: Google Cloud identity names and a hardware model's vendor are a stated limitation

The notes above left two names as they were and listed what could be done
about each. The owner decided on 2026-12-23 that both stay as they are and
that this is a limitation of the platform, not an open item. The options
listed above are closed.

- **A Google Cloud identity account's name** is its mail address, and its
  node ID is made of the same text: `gcpidentity-account-<address>`. Cut
  otherwise, the ID would change and the component would be made again. A
  name over 256 characters is still cut at the limit, wherever it falls.
- **A hardware model's vendor** names the vendor's node of the product
  reference and makes its ID, `product-vendor-<slug>`. Cut otherwise, the
  vendor's component would age out as an orphan and be made again. The
  vendor is still cut at 200 characters, wherever the limit falls.

Nothing in the code changes with this note.

## Note, 2026-12-23: an override wins over the guard for the name it names

The note above on two records whose names are one text as sent withheld an
override from both. The owner decided on 2026-12-23 that an explicit
override wins over the guard. That is the decision. How it is built is
narrower, and the narrowing is this record's, not the decision's: an entry
is applied over the guard only where it names one name of the run and no
other. The file names a text and never a record, so an entry under the
text two records share cannot say which of them it is for, and applied to
both it would send one record's names to ServiceNow for the other.

- **An entry under the text both names are cut to applies to neither
  record. To override one of them, the operator writes the entry under the
  first 256 characters of that record's name as ServiceNow holds it, on
  one line.**
- **What an entry can name.** The override file takes no text longer than
  256 characters, and an entry is found by its kind and its two names. It
  names a text, never a record. Two names that are one text as sent are
  both longer than 256 characters, so no entry holds either whole. An
  entry under the first 256 characters of a name, the cut of a release
  before this one, is still read for that name (above), and it tells the
  two apart wherever they differ within those characters: in the word the
  limit falls in.
- **Such an entry is applied** to the record of its name as it would be
  without the guard: `Matched`, the source `Override`, the entry's names
  and reason. With the write-back applying, the entry's names are sent to
  ServiceNow for that record and for no other.
- **An entry that more than one name stands behind is given to none of
  them**, as before: one under the text both names are cut to, one under
  256 characters both begin with (names that differ only beyond them), and
  one under 256 characters that are a third record's whole name. Nothing
  says whose it is. Those records still say `Not reported` with the
  reason.
- **A limit: two names that differ only beyond character 256 cannot be
  overridden apart.** No entry of the file tells them from each other.
  The operator changes one of the names in ServiceNow so that they differ
  within their first 256 characters.
- **A vendor's entry follows the same rule.** An entry of the kind
  `vendor` names a vendor, which is many records'. Where one vendor's name
  alone stands behind its key, as it is now or as the release before made
  it, the entry's name is the normalised vendor of that vendor's guarded
  records. It says nothing of a product, so such a record still says `Not
  reported` with the reason and is sent no correction; with an entry for
  its pair of names too, the record is `Matched` and takes the vendor's
  name where the pair's entry gives none. A vendor's entry under a text
  two vendors' names are cut to is given to neither vendor's records.
- **Nothing of Entrio's comes with it.** The record is given no Entrio ID,
  no comparison with Entrio's vendor name, no date and no vendor profile,
  and no answer is kept, carried or written back from Entrio's side under
  the shared key, as above. A record without an entry is guarded as
  before.
- A record that shares only its vendor's text with another takes an entry
  written for its own pair of names, which is no other record's.
- **The run says so.** The audit event `entrio.names.ambiguous` counts the
  records that still say `Not reported`, as before, and
  `entrio.names.overridden` counts the records given an entry over the
  guard, a pair's or a vendor's, with one line in the log. A record given
  a vendor's entry alone is in both. Neither holds a name.
- **The override's names do not change** when the other record goes or
  another comes. What Entrio itself answered for the name does: the Entrio
  ID and the comparison with Entrio's vendor name are withheld while the
  name is shared, and the same names are sent to ServiceNow again without
  the ID where the write-back applies. When the other record goes, the
  comparison is back in the first run and the ID in the second, with one
  correction that carries the ID. Where Entrio holds no answer for the
  name nothing changes and nothing is sent again.
- **An entry under a key that is another record's own is that record's.**
  A long name was also given an override written under its first 256
  characters when those were the whole name of a shorter record of the
  run: the longer record became `Matched` and was sent the shorter one's
  names, in releases before this one too, where both had one key. The key
  a release before made is no longer read for an override where it is the
  present key of another record of the run, a pair's or a vendor's, with
  or without the guard. The longer name is given what it would be with no
  override. The run counts such records in a warning and in the audit
  event `entrio.names.override_withheld`, without a name. With no such
  record in the run, the entry under the first 256 characters is still
  read for the longer name, as above. The same holds for the root of a
  tree that is named as a vendor: it does not take the entry of a shorter
  vendor that is another root of the same tree or a vendor the stamp of
  the run saw, and keeps its own name. A root is not counted in the event:
  a tree's roots are read more than once in a run.
- **A limit: only the override is refused.** An answer of Entrio's kept
  under the first 256 characters is still carried to the longer name, as
  the note above says, because that text was sent for both names. It ends
  by itself: once Entrio is handed the portfolio again and answers for the
  longer name as it is sent now, that answer is the name's own. A root of
  another source's tree read before ServiceNow's records are stamped sees
  only the roots of its own tree.

An entry for one record, by its `sys_id`, would be a change to the file's
format and is not built. No SQL changes.

## Note, 2026-12-26: a hosting unit that is a name alone; a site, a zone and an ESXi host are a stated limitation

The last row of "Still to do" is the two texts that say where a resource
runs, `hosting_site` and `hosting_unit` (ADR 0033). Each is cut at 256
characters twice: by the connector that reads it
(`src/ardoq_sync/connectors/placement_names.py`) and by the statement that
makes it an attribute of the canonical entity (`extractions` of
`src/ardoq_sync/canonical/site_rotation_extraction.py`). Both cut wherever
the limit fell. The two modules are new: the cuts were moved out of
`active_placement.py` and `site_rotation_views.py`, which a test holds under
400 lines each.

### What each text feeds

| Text | Read from | What is made of it |
|---|---|---|
| The site, of every source | The entity's `hosting_site` | `site_id` of `fact_app_active_placement`. A move between sites is told by comparing the sites of two runs, and the site is hashed into `placement_id` and `rotation_id`, written as `from_site` and `to_site` and signed in the envelope of the move |
| The unit of Azure, AWS, GCP and OCI | The entity's `hosting_unit` | `zone_id`: a move between zones is told the same way, and it is hashed and signed as `from_unit` and `to_unit` |
| The unit of VMware, `<cluster>/<host> (<host id>)` | The same | `zone_id`, `esxi_host_id` and `esxi_host_name`, read from its parts: a move between hosts |
| The unit of IBM ACE, Ansible, Kubernetes and ServiceNow | The same | Nothing but the field in Ardoq and the column `hosting_unit`. The ledger reads no zone and no host from it: a machine or a rack added or replaced is no move |

Neither text names a component, and no node ID is made of either.

### The decision

- **A unit that is a name alone is cut between two words.** The integration
  server of an IBM ACE resource, the host name and serial number of an
  Ansible host, the name of a Kubernetes cluster, and the rack or chassis
  of a ServiceNow configuration item or hardware asset end at the last
  space within 256 characters when they are longer. One longer word is cut at the
  limit, as before: a unit is not left out for its length. A unit within
  the limit is written as before, to the character.
- **The engine and the statement make one cut.** `unit_named` of the
  connectors' module and `words_within_sql` of the canonical one answer
  the same characters for a text of one line that is no IP address. Any
  space Python's `str.isspace` knows is a place to cut, in both: the
  statement names those characters by number in a regular expression that
  Databricks SQL and DuckDB read alike, where the space class of either is
  ASCII's alone. A record a connector wrote is read back unchanged; one
  that reached the cleansed layer another way is cut as its connector would
  have cut it, with three differences, none of which a connector's own
  record can show. The connector writes one space for a run of ASCII
  control characters, and the statement keeps them: one that is a space to
  `str.isspace` (a tab, the end of a line) is a place to cut and is taken
  from the ends, any other stays in the text. The connector answers no unit
  for an IP address, and the statement does not tell one. And a longer text
  whose whole words within the limit are an address alone is cut at the
  limit by the connector, as it always was, since an address names nothing
  and the unit is not left out for its first word; the statement answers
  the address.
- **An Ansible host's name is cut as a unit is, and its serial number is
  written whole or not at all.** The unit is the host's name and its serial
  number in brackets. Where the two together are longer than the limit the
  unit is the name alone: no part of a serial number ends it.
- **Nothing is renamed.** The unit is a field. No name, no node ID and no
  former name follows it, so the rename of this record has nothing to do:
  the field is updated where the component stands.
- **No flag and no setting.** The readers run only with
  `feature.site_rotation_attestation.enabled`, as before.

### A stated limitation: a site, a zone and an ESXi host keep their cut

By the standing decision for this record, a name that an ID or a key across
tables is made of is never cut otherwise. The site of every source, the unit
of the four clouds and the unit of VMware are such keys. They are left as
they are: cut at 256 characters wherever the limit falls, in the connector
and in the statement, to the character as before.

Cut otherwise, the first run after the upgrade would hold a workload at a
site or zone of another text than the run before. The ledger would record a
move that no workload made, sign it, and freeze the soak of the true move
before it. An application could read as compliant on the strength of it, and
the ledger is append-only: the row would stay. A region, a zone and an
availability domain are one word, so the cut can fall inside a word only in
a datacenter's, a location's or a cluster's name of more than 256
characters. That is the limit: such a name is still cut inside a word.

In a masked environment both fields are names and are replaced whole (ADR
0061), before and now. The gain is where names are real.

One difference between Ardoq and the canonical model is as old as the two
cuts and is left for the texts the ledger reads: where the limit falls on a
space, the connector's site or keyed unit ends in that space, and the
statement reads a text without the spaces around it. A unit cut between
words never ends in one, and for the four sources the field and the column
hold the same text.

### What an operator sees on the first run after the upgrade

- **The sync.** For a resource of the four sources whose unit was longer
  than 256 characters and cut inside a word, or whose cut left a space at
  the end, the field `Hosting_Unit` is updated in every environment, masked
  ones with another pseudonym. No component is renamed, made or deleted,
  and no `ardoq.cut_names` event is written.
- **The canonical job.** The entity's `hosting_unit` takes the new text. No
  version is opened in `dim_entity`, which keeps no history of where an
  entity is placed: its current row shows the former text until a version
  opens for another reason, as for every attribute it does not version. No
  row of either ledger changes: these units are no zone. The comment of the column `hosting_unit` is written again on
  `canonical_entity`, `dim_entity` and `vw_canonical_entity_current`.
- **Every other record** is written, read and pushed as before, byte for
  byte.
- **Going back a release** writes the former cut again, as a field update.

**Before upgrading**, count the units this could touch. Replace `<catalog>`
with the deployment's catalog; the schema name is the default.

```sql
SELECT _attr_provenance['hosting_unit'] AS source, count(*) AS units_to_review
FROM `<catalog>`.`03_silver_canonical`.`canonical_entity`
WHERE record_status = 'ACTIVE' AND length(hosting_unit) >= 255
GROUP BY _attr_provenance['hosting_unit']
```

A row whose source is Azure, AWS, GCP, OCI or VMware does not change. Of the
others, only a unit that was longer than the limit when it was read can
change; the model holds the cut text alone, so the query counts every unit
that fills the limit, and one of 255 characters, which may have ended in a
space. No row means nothing changes. The query was written from the table
definitions and was not run against a warehouse.

### The statements

One statement's text changes: the refresh of the survivorship candidates
(`candidates_refresh` of `src/ardoq_sync/canonical/survivorship.py`), in the
expression that reads `hosting_unit` for every source but the five named
above and the declared architecture. The comment of `hosting_unit` changes
on the three relations above. `tests/test_sql_on_both_backends.py` runs both
on the DuckDB model in every run of the suite and on a SQL warehouse when
its variables are set (`docs/testing.md`), with a rack's name longer than
the limit in the seeded estate.

Warehouse, 2026-12-26: the whole module ran on an Azure Databricks SQL
warehouse at commit `9b24e538`, 155 passed with 33,167 subtests in 79
minutes, on DuckDB and on the warehouse alike. The statement that refreshes
the candidates, the comment of `hosting_unit` and the cases that hold the
cut and the stripping of a unit to the connector's answer are among them:
a no-break space and the other space separators at the ends of a unit are
taken on the warehouse as the connector takes them. The query that counts
the units to review was not run.

**The spaces around a unit are the connector's too.** The connector takes
every space `str.strip` knows from the ends of a unit, a no-break and an
ideographic space among them. The statement read its text through `trim`,
which Databricks documents as taking the space character alone, while the
DuckDB model's takes the other space separators too. So the statement no
longer relies on it for these units: it takes from the text all that stands
between its first and its last character that is no space, by the same
class of characters it cuts at, and a text of spaces alone is no unit. The
pattern reads such a text in one pass: the warehouse's engine backtracks,
and a pattern that let it try every split of a run of spaces would take the
square of the run's length. For
the four sources the field in Ardoq and the column `hosting_unit` then hold
one text: a unit cut between words ends in no space, and none is left
around it. This changes what the statement answers only for a text with
such a space at an end that no connector wrote. A case of
`tests/test_sql_on_both_backends.py` holds a no-break space and two other
separators at each end of a unit within the limit and over it to the
connector's answer, on both back ends.

Left as it is, with the site and the keyed units: those are read through
`trim` as before, so that no text the ledger compares changes. And where a
record holds a unit at its top level that is spaces of another kind alone,
and a second one in its extra fields, a warehouse reads the first and
answers no unit; no connector writes such a record.

The row "A hosting site and unit" of "Still to do" is done for the unit that
is a name alone. A site, a zone and an ESXi host are a stated limitation.

## Note, 2026-12-28: the queries to run before an upgrade ran on a warehouse

The three queries of this record, and the first with the tables and limits the
sections above name for it, ran on a Databricks SQL warehouse over a test
estate of 1,074 entities. Each is valid as written, with the schema names of
the deployment, and each found nothing to review. With the limit set to one
character, the first counted 17 records of ServiceNow and 3 of AWS, so it finds
what it looks for. The identity, IriusRisk and Ansible tables held no record
matched to another, and the estate held no software name and no hosting unit:
for those the queries are shown to run, not to count.

## Note, 2026-12-28: with the aligner switched off

The consequence above that a node under a new name makes a second component with the
model aligner switched off no longer holds, for Lucidchart or any other source: the
component is renamed in place whatever the aligner's switches say (ADR 0088).
