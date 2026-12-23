# 0067. Cut a field's text between words

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

Every source hands the sync text that is longer than a field should hold, so
each reader has a limit. Most readers cut the text where the limit fell, in
the middle of a word if that is where it was.

That is a problem in the masked DEV and QA environments (ADR 0061). Masking
finds a mail address, a host name, an IP address or an account ID by its
shape and replaces it whole. Part of one has no such shape:

| Sent to masking | Comes out as |
|---|---|
| `ask ada.byron@apexfinancial.example` | `ask u-07f76d008df8@masked.invalid` |
| `ask ada.byron@apexfin` | `ask ada.byron@apexfin` |
| `from 10.20.30.44` | `from 10.92.14.128` |
| `from 10.20.3` | `from 10.20.3` |

So a text cut inside a value reached DEV with that part readable. A half word
is also less use to an architect than a text that stops one word earlier.

The Lucidchart source and five other texts were corrected with ADR 0065, and
ADR 0066 gave the cut one helper, `words_within` of
`src/ardoq_sync/utils/text.py`, and left the remaining cuts as a decision of
their own. This is that decision, for a field's text.

## Decision

1. **A field's text is cut between two words.** A text longer than its limit
   ends at the last space that keeps it within the limit. Any Unicode space
   is a place to cut, a no-break space included.
2. **A text within its limit is not changed,** not by one character.
3. **One word longer than the limit is left out whole.** The reader then does
   what it always did for a field with no value: the field is absent, or the
   entry is left out of its list. No placeholder is added. The one text that
   ended in three dots still does, and is the dots alone.
4. **A list joined into one text keeps whole entries and counts the rest.**
   It holds as many entries from the first as fit and ends with
   `... and N more`, as every counted list has since ADR 0061
   (`joined_within` of `src/ardoq_sync/utils/bounded_lists.py`). Masking
   keeps the count as it stands. A list is cut once, at its own limit, and
   is not cut again as a plain text. An OCI matching rule has no spaces:
   it is a list of clauses with a comma between them and is cut there.
   Two ROSA lists and a cluster's update history keep the words they
   always ended with, `(truncated: K of N)`, and `K` is now the number
   really kept.
   No sibling field holds the true number; the count in the text does. A
   messaging listing builds the text of its first 50 rows only and counts
   every row past them unread, so its count is of all the rows left out.
   Where the rows read show nothing the listing is empty: a count is never
   written alone for rows that were not read.
5. **A text the sync composes is cut once, at the end.** `Owner on <scope>,
   through group <name>` is built whole and then cut.
6. **No flag, no setting, no SQL.** There is no flag, as the correction of
   ADR 0065 had none. Each of these texts is cut in Python
   before it is written, and no view cuts it again. The next run updates the
   field of the same component; nothing is renamed, created or deleted.
7. **Names and identifiers are not in this record.** A component's name is
   how Ardoq finds it, so a new name is a rename and a decision of its own.
   A value that is one identifier (an ARN, a scope, a `sys_id`, a serial
   number, a choice label) is cut as before.

### The readers changed

| Reader | What it writes | Limit |
|---|---|---|
| `Permission.text`, `DirectoryRole.text`, `AzureRole.text` of `src/ardoq_sync/connectors/entra_identity.py` | An Entra identity's permissions, roles and the reasons it is high privilege | 256 |
| `Policy.text`, the reasons and the access key texts of `src/ardoq_sync/connectors/aws_iam_identity.py` | The same for AWS, and its credentials | 256 |
| `words` and `redacted` of `src/ardoq_sync/connectors/gcp_identity_facts.py`; display names and descriptions in `src/ardoq_sync/connectors/gcp_identity.py` | The same for Google Cloud, the resources that run as an account, and an account's description | 256 |
| `shown` and `shown_rule` of `src/ardoq_sync/connectors/oci_policy.py` | An OCI policy statement, between words; a dynamic group's matching rule, between clauses | 256 |
| `prose_of` of `src/ardoq_sync/connectors/servicenow_records.py`, used by `src/ardoq_sync/connectors/servicenow_business.py` and `src/ardoq_sync/connectors/servicenow_ai.py` | A Business Application's description; the description and the other text columns of a capability, a value stream and a stage; a model family and the regulatory frameworks | 512; 200; 500 |
| The value streams of a capability, `src/ardoq_sync/connectors/servicenow_business.py` | Whole names and the count of the rest | 512 |
| `_scalar`, `_typed` and `summary_text` of `src/ardoq_sync/messaging/rules.py`; `_joined` of `src/ardoq_sync/messaging/stamps.py` | A messaging resource's text fields, lists and listings; the names a stamp lists | 256; 512 |
| `_clip` of `src/ardoq_sync/sync/cmdb_first.py` | A value quoted in a CMDB-first difference | 80, with `...` |
| `finding_of` of `src/ardoq_sync/security_findings/model.py` | A finding's standard and control | 256 |
| `_field` and a node's description in `src/ardoq_sync/declared_sources/reader.py` | A declared source's text fields, each entry of its lists, and its description | 1000 |
| `sensitivity_text` of `src/ardoq_sync/connectors/collibra.py` | A Collibra sensitivity | 100 |
| `safe_words` of `src/ardoq_sync/connectors/kubernetes_nodes.py` | A node's image, a project's and an operator's display name | 256 |
| `_guest_os`, the guest system and the SQL Server edition in `src/ardoq_sync/connectors/azure_migrate_vmware.py` | What Azure Migrate calls a machine's system, and an edition. Only ASCII's space is a place to cut here, as in the rest of that reader | 200 |
| `_upgrades` and `pool_fields` of `src/ardoq_sync/connectors/openshift_cluster_manager.py` | A ROSA cluster's upgrades and pools, each entry whole | 2000 |
| `DogTag.fields` of `src/ardoq_sync/utils/dog_tag.py` | The tags as they were read, each whole | 256 |
| `_history_text` of `src/ardoq_sync/connectors/kubernetes_openshift.py` | A cluster's update history, each entry whole | 2000 |
| `clean_words` of `src/ardoq_sync/intel/models.py` | A threat-intelligence object's description | 2000 |

### How to cut a text in a new reader

Use the helpers of `src/ardoq_sync/utils/text.py`. Do not slice.

| The value is | Use |
|---|---|
| Words people wrote, or words built around a name | `words_within(text, limit)` |
| A list shown as one text | `joined_within(entries, limit)` of `src/ardoq_sync/utils/bounded_lists.py` |
| A value quoted with three dots after it | `clipped_words(value, limit)` |
| One identifier | `bounded(value, limit)`, and say in a comment that it is one word |

## Consequences

- Of a value masking finds by its shape (a mail address, a host name, an
  IP address, an account ID, a GUID: each one word) a masked environment
  is sent all or nothing from these readers.
  `tests/test_field_text_cuts.py` gives every reader a mail address, a
  host name, an IP address and an account ID across its limit and masks
  what it writes. A name of several words is not such a value: see the
  limits below.
- A text over its limit is a few characters shorter than before: it loses the
  part of the last word that fitted.
- A value of one long word is no longer shown in part. A CMDB-first
  difference then shows `...` alone for a value of one word over 80
  characters, which is accepted. An OCI statement of one such word is empty,
  which is accepted too: a statement is words with spaces between them.
  A matching rule is not, so it is cut between its clauses and ends with
  the count of the rest; of one clause longer than the field the count
  alone is written.
- An identity keeps its privilege level, which is judged from the role and
  never from its text. A reason that cannot be written is left out of the
  list. Only an Entra reason begins with a name, so only there can every
  reason be left out; the list then holds `A grant whose text is too long
  to show` and is never empty.
- A list that was cut without a word now ends with its count, and a
  messaging list of more entries than are kept says how many more. An
  empty entry of a messaging list is left out, where it left a comma.
- A URL's user and password are removed whole from an OCI statement or
  rule and from a Google Cloud text before it is cut. Before, the user
  was left in front of the replaced address.
- A messaging field that takes the last part of a path gets nothing from a
  path longer than the limit. Before, the last part of the cut path was
  written as if it were the name.
- A ServiceNow field read from several columns takes the next column when the
  first holds one over-long word.
- ServiceNow's `value_of` and `display_of` are unchanged; a column of
  sentences is read through `prose_of`.

### Limits

- A name of several words that the limit falls in can still show its
  first words in a masked environment. Masking replaces a name of a tree
  as its whole run of words, and the words left are not that run.
  `tests/test_field_text_cuts.py` holds the case, to be changed with the
  correction.
- A cut text carries no sign that it was cut. Only a list says what it
  left out.
- A field whose text is now left out is emptied in Ardoq on the next run
  by the clearing of ADR 0031. Four cases keep the text the field had, the
  old cut included:
  - The workspace's fields could not be read that run.
  - The clearing is switched off; it is on unless a deployment turns it
    off.
  - The field is one whose value the run could not work out, so it is
    left as unknown and not as empty.
  - The field is mapped only by a built-in default and the component comes
    from a source that is not one of that field's carriers, such as a
    declared source. It is emptied once the mapping is published.
- A URL's user is still left where its password holds a `/`, `?` or `#`
  that is not encoded, or where the user and password are longer than 512
  characters, or stand past the first 2,048 characters after the scheme.
- Everything before the first `@` of a URL's hosts is taken as the user,
  since a password may hold a comma. In a list of hosts, those that come
  before the first host with a user are therefore not shown. No secret is
  written.
- Silver holds the values of the newest record. The Bronze rows of
  earlier runs are history and keep what was read then.

### Left as it is

- Names: a record's, a finding's, a messaging resource's, an identity's and
  the others a component is found by. A ServiceNow vendor is one of
  them: a vendor component is named from it. The hosting site and unit of
  `src/ardoq_sync/connectors/active_placement.py` are names too, and are
  also cut in SQL, in `src/ardoq_sync/canonical/site_rotation_views.py`:
  the two change together, with a run against a warehouse.
- Single identifiers, dates and choice labels. Among them, read and found to
  hold no text of several words: a vSphere property (firmware, version,
  build, UUID), the values the data stamps compare with their rules (a
  level, an owner, a region, an application's identifier), a cloud network's
  ranges, identifiers, service and DNS names, the environment tag, a tag's
  key and value in Google Cloud and Azure Migrate, and the other Kubernetes
  and Azure Migrate values (versions, states, host names, identifiers).

## Alternatives considered

- **Mask the part as well.** Masking would have to guess what a fragment
  was the start of. It cannot tell `10.20.3` from a version number.
- **Raise the limits.** A longer limit moves the cut; it does not remove it.
- **End a cut text with a mark.** It would change every text that is cut
  today and tell a reader little. The lists that count what they leave out
  already do; plain text does not.
- **A flag.** The correction ADR 0065 made had none. Showing part of a mail
  address in DEV is not a behaviour anyone would choose.

## Note, 2026-12-22: ServiceNow names

ADR 0068 cuts a ServiceNow record's name between words and renames its
component in place. Item 7 above and "Left as it is" still hold for every
other name. `value_of` and `display_of` are unchanged; a record is named
through `record_names` of `src/ardoq_sync/connectors/servicenow_records.py`.

## Note, 2026-12-23: the sentence that stands for the reasons left out

The list of an Entra identity's reasons, when every reason is left out, held
`A grant whose text is too long to show`. By the owner's decision it now
holds `Too long to display`: the sentence the decision above quotes is no
longer the one written. The text above is left as it was decided. A component whose
field holds the earlier sentence is given the new one by the next run that
reads the identity, as any field whose value changed: the component, its
`_id` and its other fields are as they were.
