# 0051. Say what a data architect acts on, on every data store, from one rules file

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

The model holds data in places that do not speak to each other. Collibra gives
communities, domains, systems and data sets with a sensitivity (ADR 0016).
Databricks gives catalogs and schemas (ADR 0035). ServiceNow gives information
objects. The cloud sources give buckets, databases, warehouses and caches as
plain resources.

Nothing says of a bucket or a database that it is a data store, how sensitive
its data is, whether anyone answers for it or which jurisdiction holds it, and
nothing says which lakehouse schema feeds which. Those are the four questions a
data architect asks of an estate, and every source already holds part of each
answer: tags and labels, a location, an owner, and in Unity Catalog the lineage
of every table.

## Decision

1. **One rules file.** `src/ardoq_sync/data_architecture/rules.json` names
   which resource types are data stores and of what kind, which tags and fields
   state a classification or an owner, the words that name no owner, where a
   source keeps its tags and locations, which resource types are regions, and
   the jurisdiction of each region. `rules.py` validates it and refuses a file
   it cannot follow. Adding a store type, a tag key or a region is an edit to
   that file. A type is compared as its source writes it: the AWS source
   writes `AWS-S3-Bucket` for `AWS::S3::Bucket`, and both are one type. A node
   that only groups the resources of its own type, as that source's type level
   does, is no store.
2. **One vocabulary, and the most sensitive wins.** A classification is
   `Public`, `Internal`, `Confidential` or `Restricted`, read with the function
   the Collibra source ranks a sensitivity word with. Every tag and field that
   states one is read, the tags of every tag set a source keeps (GCP labels and
   Resource Manager tags, OCI freeform and defined tags), and of levels that
   disagree the most sensitive is believed and `Classification disagrees` is
   said: a store is never said to be less sensitive than something says it is.
   A store that states none says `Not classified`. A value that names no level
   is said to be unrecognised and is not copied: a tag is free text from
   outside. A level that is negated or is part of a hyphenated word,
   `Not Public` or `public-facing`, states none.
3. **An owner is someone.** A store says `Owner named` when a tag or field the
   rules list names one, and `No owner` otherwise; `none`, `n/a`, `tbd` and the
   other words the rules list name nobody, however they are punctuated or
   capitalised, and so does a value without a letter. What manages a resource
   is not its owner. What a store states of its owner itself decides, a
   placeholder included; a tag the source lists as inherited counts only where
   the store states nothing.
4. **A region is named whole.** Each region of AWS, Azure, Google Cloud and
   OCI is listed by its full name under one jurisdiction; no rule reads the
   beginning of a name as a place, so `eu-west-2` is in the United Kingdom,
   `eu-jovanovac-1` in Serbia and a catalog called `users` is nowhere. A region
   whose name ends in a digit also matches its zones, one letter or a hyphen
   and one letter after it, and nothing longer: an AWS local zone is named
   after a region it may be in another country than. A short place name that
   only Google Cloud uses is read on its resources alone. `global` is a
   location and no jurisdiction, and the level a source files a resource
   without a location under is not read as one. An S3 bucket is where its own
   regional host name says, never where the client that listed it is. A store's
   own location is
   believed first; without one, the nearest thing above it that states a
   location, or that is a region by its type. The name of anything else is
   never read as a region. A region the file does not name says `Unknown`.
5. **Unknown is never the same place.** Everything above a store says how many
   stores it holds, how many of them state no classification, the most
   sensitive classification among the rest and their jurisdictions. Every
   store below is counted, each once, a schema and the catalog that holds it
   both: the two counts are over the same stores, so a classified schema never
   hides the unclassified ones beside it. Where a
   store's jurisdiction is unknown, what it is counted with says
   `Not all known` and never `One jurisdiction`; two known jurisdictions are
   `Several jurisdictions` whatever the rest are. The same holds for the
   stores that share an application. A connection between two stores that are
   not known to be in one jurisdiction is named on both of them.
6. **No tag supplies a field.** The mapper reads a tag's bare key where no
   field of that name is set. Every node the stamps judge therefore carries
   each of its fields, with a value or with none, and any node with a tag named
   like one of the fields carries that field with none.
7. **Each tree alone, before its push.** The engine stamps the tree of each
   source that reads an estate's data stores (AWS, Azure, Google Cloud, OCI,
   Databricks, Collibra, ServiceNow) after it is read and before it is pushed
   or staged; a component an architecture repository declares is a drawing of
   a store and is not judged. All of it is behind
   `feature.data_architecture.enabled`, off by default. Ardoq and the Unity
   Catalog read model hold the same fields. Statements about an application
   cover its stores in one source; Ardoq's reports group across workspaces by
   the application's dog-tag.
8. **Lineage from Unity Catalog, at schema level.** With the flag on the
   Databricks source asks
   `GET /api/2.0/lineage-tracking/table-lineage` for each table
   `table-summaries` names, at most 500, and connects each schema to the
   schemas its tables feed. Table names are not kept. The system table
   `system.access.table_lineage` is not used: it needs a grant on
   `system.access` and a running warehouse.
9. **Lineage never fails a run.** A listing that cannot be read gives
   `Not reported`; a table that cannot be read is passed over, and the first or
   the fifth ends the reading with `Partly read`. Each failure is logged
   through `sanitize_for_log`.
10. **Off means absent.** The flag switches the stamps on the way a ServiceNow
    product is switched on (ADR 0032), under the name `data`. With it off the
    blueprint and the readiness check ask for none of the fields, reports,
    viewpoints, broadcasts or charts, and the data governance use case is as
    it was.
11. **Plain data for Ardoq.** `model.py` holds every field name, value, report,
    viewpoint, broadcast and chart and imports nothing, so the registries and
    the use-case blueprint take it with one line each without importing the
    engine.
12. **One scoring rule.** The architecture scorecards (ADR 0050) score an
    application from the fields its resources carry, so a store's
    classification is one more field a rule can read. The packaged rules file
    gains `SEC-11`, "Every data store states a classification", under the
    Security pillar: a store that says `Not classified` fails it. Only a store
    carries the field, so a resource that is no store is not assessed, and
    with this flag off nothing carries it and the rule is not assessed for any
    application. A finding (ADR 0048) and the internet node (ADR 0049) are in
    no list of store types: they are never stamped and never counted by what
    holds them. Owner and residency are left to the reports: an owner tag is
    not a pillar's practice the way a classification is, and `Unknown`
    residency is often the rules file's gap, not the application's.

## Consequences

- Nineteen fields, a report "Data Store Governance" for each of AWS, Azure,
  Google Cloud, OCI and Databricks, the report "Lakehouse Data Lineage", the
  viewpoints "Data Domain to Data Store" and "Lakehouse Lineage", nine
  broadcasts and the charts on the data officer's dashboard, all only while
  the flag is on. With it off the blueprint holds the sixteen reports it held.
- No new setting, credential or permission. Lineage is one request for each
  table: 136 for the workspace it was run against on 2026-12-18.
- A classification is only as good as the tags a team keeps. A store nobody
  tagged says `Not classified`, which is the finding.
- An application whose stores are in two sources is not compared by the sync;
  the reports do it by dog-tag.
- Residency follows the providers' own lists of regions, read on 2026-12-18.
  A new region is `Unknown` until the file names it, and a location that spans
  countries (a Cloud Storage dual-region of London and Frankfurt) is a
  jurisdiction of its own.
- A store that keeps a copy of itself elsewhere is in both places, where its
  source says where the copy is. Azure answers a geo-redundant storage account
  with the region of its copy (`properties.secondaryLocation`) in the
  properties the source already receives; with the flag on the source keeps it,
  the store names it in `data_secondary_region` and is counted in the
  jurisdiction of both. A copy in another jurisdiction is the gap
  `Replicated to another jurisdiction`; a copy in a region the rules do not
  name makes the store's whereabouts not all known. No request is added.
- AWS, Google Cloud and OCI stores say the region they are in alone: those
  sources keep nothing of where a read replica, a cross-region copy or a peer
  database is, so a store of theirs replicated abroad is not flagged. Reading
  it needs those sources to keep the fact first.
- A bucket whose regional host name the AWS source did not keep says
  `Unknown`.
- Not covered: retention, column-level lineage, and the relation between a
  ServiceNow information object and the application that uses it.
