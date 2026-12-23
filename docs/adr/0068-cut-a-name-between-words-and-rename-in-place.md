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
| `source_product_name`, the text sent to be cleansed | **Unchanged.** Its answers are found by this text, so it keeps the former cut until the names sent to be cleansed are decided |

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
- **One ServiceNow name is still cut inside a word: the title of discovered
  software.** It is the product's or the publisher's name as `clean` of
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
