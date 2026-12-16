# 0022. Read the ServiceNow CMDB, align every connector on the dog-tag, and classify the estate in CSDM 5.0

- **Status:** Accepted
- **Date:** 2026-11-22

## Context

The enterprise keeps its application and technology portfolio in ServiceNow:
Business Applications (`cmdb_ci_business_app`) carry an `APMnnnnn` number,
Technology Product Models (`sn_tech_product`) a `TRMPnnnnn` number, and
ServiceNow Discovery fills the CMDB with the servers, virtual machines,
databases and services it finds, related by `cmdb_rel_ci`. Every other source
the platform reads (the clouds, vSphere, AWX, GitHub, Collibra, IBM ACE and
B2Bi, the architecture manifests) knows the same estate under its own IDs.
The one key they share is the proprietary "dog-tag": a tag, label, topic,
host variable or field whose value names the `APMnnnnn` a resource belongs to
and the `TRMPnnnnn` it is built on.

Without ServiceNow the platform cannot say which application owns a virtual
machine, whether a CI ServiceNow claims still runs, or what CSDM class an
entity is. Two risks shape the design. A dog-tag names what a resource
*belongs to*, not what it *is*: fifty virtual machines tagged `APM12345` are
fifty machines, and treating the tag as an identity key would merge them into
the application. And a partial CMDB read is as dangerous as any other
truncated read (ADR 0016).

## Decision

- **One dog-tag parser for every connector.** `utils/dog_tag.py` reads the tag
  from wherever a source keeps it, under any of `DOG_TAG_SOURCE_KEYS`, compared
  without case. A value may hold several keys, split on commas, semicolons,
  bars, spaces or the double underscore GCP labels need. Well-formed keys are
  stamped as `dog_tag_apm` and `dog_tag_trmp` (the first) and
  `dog_tag_apm_all` and `dog_tag_trmp_all` (every one); a malformed token is
  kept as `dog_tag_invalid`, never dropped, so data quality reports it. A record
  without a tag is stamped nothing. AWS and Azure tags, GCP labels, OCI freeform
  and defined tags, vSphere tags (the REST API exposes no custom attributes, so
  the category name is the key), AWX host variables, GitHub topics and, when the
  organisation defines them, custom properties, Collibra attributes of the
  configured types, ACE and B2Bi fields all go through it. Entrio's catalogue is
  staged as Entrio returns it, so the canonical model parses an Entrio record's
  raw `dog_tag`, `dogtag` or `u_dog_tag` instead.
- **A ServiceNow connector that reads whole or fails.** `connectors/servicenow.py`
  reads the Table API with OAuth client credentials or basic authentication,
  from API Management named values only, against an instance URL
  `validate_url` accepts. It reads Business Applications, Technology Products,
  each configured CI class from its own table (so every class keeps its own
  fields), `cmdb_key_value` dog-tags and the `cmdb_rel_ci` relationships of the
  types the canonical model reads. A page that is not 200, holds no `result`
  array or redirects, and a table longer than `MAX_PAGES` pages, fail the
  source for the run. ServiceNow applies a page's limit before its access
  rules, so a page may hold fewer rows than asked while more follow; only an
  empty page ends a table. The tree is the instance, a group per kind, then the
  records, each stamped with its CSDM class and domain, life cycle and dog-tag.
  A CSDM life cycle is valid when it has both a stage and a status and neither
  is the `TBD` ServiceNow sets for an unmapped legacy value; the instance's
  `life_cycle_control` table is not read.
- **Links start in the ServiceNow workspace.** A Discovery CI links to the cloud,
  VMware or Ansible component it names (by provider ID, VMware instance UUID,
  AWS ARN or its resource part, or host FQDN); a Business Application to every
  pushed component whose dog-tag names its `APMnnnnn`; a Technology Product to
  every one naming its `TRMPnnnnn`. Each kind has a reference type of its own
  and a feature flag, and is reconciled only for the sources this run pushed, so
  the types need exist in the ServiceNow workspace's model only.
- **Identity versus relationship in the canonical model.** A Discovery CI and the
  resource it names are one entity: `EXACT_NATURAL_KEY` keys a CI by every
  runtime binding it names, a VMware machine by its instance UUID too and an
  Ansible host by its FQDN. A new rule, `EXACT_DOG_TAG` (priority 2, enabled),
  keys by dog-tag only the records whose own key it is: Business Applications,
  declared software systems, Collibra systems and Entrio applications by
  `APMnnnnn`; Technology Products and technology standards by `TRMPnnnnn`. A
  technology standard is otherwise never matched; this rule is its one way to
  meet the product model of its number. Every other tagged record keeps its own
  entity and is related instead: `REALIZED_BY` from the application to software
  so tagged, `SUPPORTED_BY` to anything else, `STANDARDIZED_ON` to the product.
  `cmdb_rel_ci` relationships keep their types (`RUNS_ON`, `DEPENDS_ON`,
  `CONTAINS`, `CONSUMES`, `REALIZES`).
- **CSDM 5.0 classes and new canonical attributes.** ServiceNow records fall in
  CSDM entity classes (`BUSINESS_APPLICATION`, `TECHNOLOGY_PRODUCT`, the service
  and offering classes, and a Discovery CI in the class of the cloud, VMware or
  Ansible record of the same resource). `canonical/csdm.py` derives each
  entity's CSDM class from its declared one or its entity class, in SQL and in
  Python, and its domain from the class. `canonical_entity` gains `dog_tag_apm`,
  `dog_tag_trmp`, `csdm_class`, `csdm_domain` (derived), `csdm_lifecycle_stage`,
  `csdm_lifecycle_status`, `tbm_cost_pool`, `tbm_tower`, `tbm_sub_tower` and
  `cost_center`, survived with ServiceNow first. The warehouse path and the
  Lakeflow pipeline render the same expression trees.
- **Registry-driven Ardoq types.** ServiceNow nodes map to Ardoq types through
  `TYPE_REGISTRY` entries named for the CSDM classes and their fields through
  `ATTRIBUTE_REGISTRY`; the mapper names no type. A default field is published
  only when the workspace model has it.

## Consequences

- Tables created by an earlier release gain the new columns by `ALTER TABLE ...
  ADD COLUMNS`, after reading `information_schema.columns`, since Databricks has
  no `ADD COLUMNS IF NOT EXISTS`; the snapshot inserts name their columns, so a
  column added at the end is filled correctly. A pipeline-owned table is never
  altered. The first run after the upgrade opens a new `dim_entity` version of
  every entity, since its provenance map gains the new attributes.
- The canonical statements grow: every source's pivot carries the CSDM class
  derivation and the relationships carry a dog-tag join per source.
- `RegistryManager` moves to `ardoq_sync/registries.py`; its logger is now
  `ardoq_sync.registries.RegistryManager`.
- Operators create the three reference types in the ServiceNow workspace and turn
  on `feature.servicenow_runtime_links.enabled` and `feature.dog_tag_links.enabled`
  when they want the links.

## Note, 2026-11-22

"A default field is published only when the workspace model has it" was not
implemented when this record was accepted: a published `ATTRIBUTE_REGISTRY`
replaced the defaults, and nothing checked a field against the model. ADR 0024
implements it, sends fields in `customFields`, and lets a `10-standards/` entry
carry the `TRMPnnnnn` that `EXACT_DOG_TAG` joins a technology standard by.

## Note, 2026-12-01

The three kinds of link that reach one target workspace are reconciled in one
pass: the two workspaces are read and indexed once and every kind's changes go
in one batch (`ArdoqClient.reconcile_link_sets`). Each kind is still reconciled
as on its own: an unresolved link of one kind keeps that kind's stale links and
no other's. A failure is logged once for the workspace, not once a kind.

## Note, 2026-12-04

The Decision says the warehouse path and the Lakeflow pipeline render the same
expression trees, and that the CSDM class is derived in SQL and in Python. The
expression trees are gone: survivorship and the CSDM derivation are one SQL
text, which the warehouse and the pipeline both run, and the tests run that text
in DuckDB and SQLite. ServiceNow cost amounts are summed as decimals and rounded to
four places, so a rollup of them carries no binary float error.

## Note, 2026-12-15

Run against a ServiceNow developer instance and live Azure, AWS, GCP, OCI and
GitHub sources, with the canonical job on a Databricks SQL warehouse:

- A Business Application's `data_classification` has the choices Public,
  Internal, Confidential and Highly Sensitive. The model's highest sensitivity
  is `Restricted`, so "Highly Sensitive" passed through as a word no rule
  knows. The ServiceNow source now reads it as `Restricted`
  (`src/ardoq_sync/connectors/servicenow_records.py`).
- A cloud resource, a repository and a configuration item that carry an
  application's key were related to its Business Application, and a virtual
  machine joined the configuration item whose `object_id` names it.
- The key is matched to the Business Application's `number`. An instance
  numbers its applications itself, so the tags must carry the numbers the
  instance gave, or the numbers be set to the keys in use.
- `docs/tagging_strategy.md` states the tag each platform carries the key in.
