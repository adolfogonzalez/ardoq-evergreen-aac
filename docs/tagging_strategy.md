# Tagging Strategy

What to tag on the resources the sync discovers, and what to leave out. The
strategy follows what the code reads: a tag the sync does not read changes
nothing in Ardoq, and an attribute tagged in two places has two owners.

## 1. The rule

A resource carries the key of the Business Application it belongs to, and
nothing the CMDB already knows about that application.

- **One required tag: the dog-tag.** It holds the application's key
  (`APMnnnnn`) and, where the resource runs a Technology Product, the product's
  key (`TRMPnnnnn`) (ADR 0022). Every connector but IBM B2Bi reads it
  (`src/ardoq_sync/utils/dog_tag.py`).
- **One fallback tag: `Owner`.** An email address. It names a resource's owner
  only when no better source does: the declared architecture, the CMDB, the
  portfolio and the data catalogue all come before a cloud tag
  (`CANONICAL_SURVIVORSHIP_REGISTRY`, `owner_email`).
- **Everything else comes through the key.** Criticality, data sensitivity,
  cost centre, business unit, life cycle and TBM placement are read from the
  Business Application and the Technology Product in ServiceNow, from the
  portfolio and from the data catalogue. The sync does not read them from a
  cloud tag. Tagging them on a resource creates a second copy that nothing
  reconciles.

The dog-tag is issued by the CMDB. A Business Application gets its `APM` key
and a Technology Product its `TRMP` key in ServiceNow, and teams copy the key
onto what they deploy. The keys are never invented in a cloud account.

## 2. The tags

| Tag | Required | Value | What reads it |
| :--- | :--- | :--- | :--- |
| `dog-tag` | Yes, on every resource a team deploys | One `APM` key, and the `TRMP` keys of the products the resource runs | Every connector. Stamped as `dog_tag_apm`, `dog_tag_trmp` and their `_all` lists; mapped to `Dog_Tag_APM` and `Dog_Tag_TRMP` in Ardoq; joins the resource to its application in the canonical model. |
| `Owner` | Yes on Azure, AWS and OCI; not possible on GCP | The accountable person's or team's email address | The owner of the resource in Ardoq and in the canonical model, when no earlier source names one. On OCI a defined tag named `Owner` is read before a free-form one, which answers only where no defined tag names an owner (ADR 0056). Read from a tag named exactly `Owner` or `owner_email`. |
| `Application` | Recommended | The application's name, for people reading the console | Kept with the resource's tags. Not mapped to a field: the name comes from the Business Application. |
| `Environment` | Recommended | `prod`, `test` or `dev` | Kept with the resource's tags. Not mapped to a field. |

Not tags: `Criticality`, `DataClassification`, `CostCenter`, `BusinessUnit`,
`Lifecycle`. Record them on the Business Application.

The dog-tag's own name may be written `dog-tag`, `dog_tag` or `dogtag`, in any
case. Two keys of one kind may also be given their own tags, `dog-tag-apm` and
`dog-tag-trmp`. Use `dog-tag` unless the platform forbids the hyphen.

### The value

- An application key is `APM` and five or more digits; a product key is `TRMP`
  and five or more digits. Case does not matter: `apm10001` is read as
  `APM10001`.
- Several keys are separated by a comma, a semicolon, a pipe, a space or a
  double underscore.
- A resource belongs to one application. A shared resource (a cluster, a
  network) may name several; the first in sort order is its primary key and all
  are kept.
- A token that is not a well-formed key is kept as `dog_tag_invalid` and
  reported by data quality. A misspelt tag is a defect for its owner to fix; it
  is not treated as the absence of a tag.
- A resource with no dog-tag is reported as missing `Dog_Tag`.

## 3. How each platform carries it

Each platform limits what a tag may hold, so the same value is written
differently.

| Platform | Where | How to write `APM10001` and `TRMP20001` | Limits that matter |
| :--- | :--- | :--- | :--- |
| Azure | Resource tags | `dog-tag` = `APM10001, TRMP20001` | Tags are not inherited from the resource group; tag each resource, or assign a policy that copies the tag down. |
| AWS | Resource tags | `dog-tag` = `APM10001 TRMP20001` | A tag value may hold no comma: separate the keys with a space. Tag the CloudFormation stack and its resources inherit the tags; the stack name is read from `aws:cloudformation:stack-name` and each resource is linked to its stack. |
| GCP | Labels | `dog-tag` = `apm10001__trmp20001` | A label holds only lowercase letters, digits, hyphens and underscores, so the keys are lowercase and joined by a double underscore. A label cannot hold an email address, so GCP carries no `Owner`; the owner comes from the application. |
| OCI | A defined tag in any namespace; free-form tags where no defined tag carries a dog-tag | `dog-tag` = `APM10001, TRMP20001` | A tag default on a compartment can apply the tag to everything created in it. A defined tag is set only by who may use its namespace, so where both kinds carry a dog-tag the defined one is read alone (ADR 0056). |
| VMware vSphere | vSphere tags on the virtual machine | A tag named after the key in a category named `dog-tag` | The account needs the tagging privilege; without it the inventory syncs with no tags. |
| Ansible AWX | Host variables | `dog_tag: APM10001, TRMP20001` | A variable name may hold no hyphen: use `dog_tag`. |
| GitHub | Repository topics, or a custom property | The topics `dog-tag-apm10001` and `dog-tag-trmp20001` | A topic holds only lowercase letters, digits and hyphens, and one key. |
| ServiceNow | The Business Application's and Technology Product's own number, a `u_dog_tag` field on a CI, or a key value | `u_dog_tag` = `APM10001, TRMP20001` | The application's own key is its dog-tag; a CI names the application it serves. |
| Lucidchart | A shape's custom data | `dogTagApm` = `APM10001`, `dogTagTrmp` = `TRMP20001` | Written by the generated diagrams. |
| Databricks | A catalog's or a schema's properties; a warehouse's, cluster's, job's or endpoint's tags | `dog-tag` = `APM10001, TRMP20001` | Read as a cloud's tags are. |
| Kubernetes | A resource's labels, or its annotations; its namespace's where it has none | The label `dog-tag: APM10001`; the annotation `owner: owner@example.com` | A label's value holds no comma or `@`, so two keys go in the `dog-tag` annotation and the owner in an annotation. A namespace's dog-tag and owner are those of everything in it that states none. |
| Jira | An epic's labels | The labels `dog-tag-apm10001` and `dog-tag-trmp20001` | A label holds no space, and one key. A project carries the keys of all its epics. |
| Microsoft Entra ID | An app registration's or a service principal's tags | The tags `dog-tag-apm10001` and `dog-tag-trmp20001` | A tag holds no space, and one key. A service principal with no such tag takes its app registration's. |
| AWS IAM | A role's or a user's tags | `dog-tag` = `APM10001, TRMP20001` | Read as a cloud's tags are. A role AWS manages and the root user are not the account's to tag and are not asked for one. |
| Google Cloud identity | A service account's description, or a Resource Manager tag bound to it | The word `dog-tag-apm10001` in the description; the tag `dog-tag` = `APM10001` | A service account has no labels. One that states no dog-tag takes the dog-tag of the resources that run as it, read in the order of their names, then a tag it inherits; where those resources name several applications it says `Owned by several applications` and takes the first of their keys in order. A key takes its account's. |
| Oracle Cloud identity | A user's, group's, dynamic group's or policy's free-form tags, or its defined tags of any namespace | `dog-tag` = `APM10001, TRMP20001`; `Owner` or `owner_email` | Read as an OCI resource's tags are: a defined tag before a free-form one, for the owner and for the dog-tag (ADR 0056). A dog-tag or an owner tag makes the identity `Owned`; the owner's address is not kept. Only a dynamic group is judged for its dog-tag, since it is a workload's identity. |
| Architecture as code | The manifest | The element's dog-tag | Declared, never discovered. |

## 4. What the key gives a resource

With the dog-tag in place and `feature.dog_tag_links.enabled` on, a resource in
Ardoq is linked to its Business Application and Technology Product. In the
canonical model the key joins:

- the resource to the application's owner, criticality, sensitivity, life cycle
  and cost placement, without a tag for any of them;
- a repository to the application it builds;
- each place an application runs to the application, so the placement and
  rotation ledgers can say which site is active and which is standing by
  (ADR 0033).

A resource without the key still syncs, under its account and region, but
belongs to no application: it appears in no application's view and counts
against data quality.

## 5. Rolling it out

1. Issue the keys in ServiceNow: every Business Application and Technology
   Product has its number before anything is tagged.
2. Tag at the source of deployment, not by hand: stack tags in CloudFormation,
   `tags` in Terraform and Bicep, labels in the GCP modules, free-form tags or
   tag defaults in OCI, topics in the repository template.
3. Enforce where the platform can, so that an untagged resource is refused
   and not only reported ([section 6](#6-enforcing-it)).
4. Read the data quality report after each run. A resource missing `Dog_Tag`
   and every `dog_tag_invalid` value is a finding for the resource's owner.
5. Do not add a tag for an attribute the application already records. Correct
   the application's record instead.

## 6. Enforcing it

A report finds an untagged resource after it exists. Each of these refuses it.
The files are in `examples/tag-enforcement/`, with the commands that apply
them.

| Platform | Control | What it refuses | What it does not |
| :--- | :--- | :--- | :--- |
| Azure | The built-in policy "Require a tag on resources", assigned once for `dog-tag` and once for `Owner` at a management group, a subscription or a resource group | Any resource created or updated without the tag | A resource group, which is not a resource; what existed before the assignment, which is reported as non-compliant |
| AWS | A policy that denies `ec2:RunInstances`, `rds:CreateDBInstance` and `lambda:CreateFunction` when the request carries no `dog-tag` or no `Owner` tag. An identity policy on a deployment role, or a service control policy on an organisation | An instance, a database or a function created without both tags | A bucket; a role the organisation manages, which only the organisation can bind; what exists |
| OCI | A tag namespace with the keys `dog-tag` and `Owner`, each given to a compartment as a tag default whose value the user must supply | Any resource created in the compartment without both | What exists; a resource a service creates on its own behalf may fail to be created |
| GCP | An organisation policy with a custom constraint | Inside an organisation, a resource without the label | A project outside an organisation has no such control |

An AWS Organizations tag policy is not in this table. It holds a tag's
spelling and its allowed values to a standard; the refusal of a resource
without the tag is the deny statement above.

On OCI a required tag is a defined tag, in a namespace. The sync reads the
dog-tag from a defined tag in any namespace, and the owner from a defined tag
named `Owner`, so a compartment that requires both needs no free-form copy.
Where a defined tag and a free-form tag both state the owner or the dog-tag,
the defined one is read and the free-form one is not: anyone who may update a
resource can set a free-form tag, and only who may use the namespace a defined
one. A free-form tag still answers where no defined tag speaks. The OCI source
and the Oracle Cloud identity source read their tags by this one rule
(`src/ardoq_sync/connectors/oci_tags.py`).

Enforce after the keys are issued and the deployment templates carry them:
the control stops a deployment, and a team with no key to write is stopped
for no reason of its own.

## 7. Example

One application, Customer Platform (`APM10001`), running a product
(`TRMP20001`), deployed in four clouds:

```text
Azure  key vault        dog-tag=APM10001, TRMP20001   Owner=team@example.com  Application=Customer Platform  Environment=prod
AWS    stack            dog-tag=APM10001 TRMP20001    Owner=team@example.com  Application=Customer Platform  Environment=prod
GCP    bucket           dog-tag=apm10001__trmp20001   application=customer-platform  environment=prod
OCI    bucket           dog-tag=APM10001, TRMP20001   Owner=team@example.com  Application=Customer Platform  Environment=prod
GitHub repository       topics: dog-tag-apm10001, dog-tag-trmp20001
```

Every one of these was read by its connector from a live account with these
values (`docs/testing.md`, Live runs).
