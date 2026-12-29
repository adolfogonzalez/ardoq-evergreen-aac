# 0090. Give the review the scorecards and the product capabilities, on every cloud

- **Status:** Accepted
- **Date:** 2026-12-29

## Context

A run scores each application against the Azure Well-Architected Framework and
the cyber resiliency objectives of NIST SP 800-160 Vol. 2 (ADR 0050). It also
reads which capabilities of a product a resource uses, such as the versioning of
a bucket (ADR 0037, ADR 0039). Ardoq shows both.

A review can be answered from the curated data without Ardoq (ADR 0077,
ADR 0078). There it found neither. The review pack said nothing of a scorecard,
and no area of the coverage said that it was left out.

The capabilities were read for AWS, Azure and VMware alone. ADR 0087 named that
as its one exception. So no scorecard rule about storage could be judged on
Google Cloud or Oracle Cloud.

## Decision

### The scorecards are kept in the curated data

The tree a run sends to Ardoq is staged as a source of its own,
`ArchitectureScorecard`, with a class of its own. A scorecard is a statement about
an application and no part of the estate: it is matched to nothing, related to
nothing, never scored for data quality as an application is, and reached by no
failure. No other score is made, no order of applications and no approval.

Two views read the newest scoring:

- `vw_application_scorecards_current`: each score, what was not assessed, how many
  rules could be judged, on how many resources and when.
- `vw_application_scorecard_findings_current`: each rule an application fails, how
  many resources fail it, up to ten of their names and what would change it.

A scorecard is tied to its application by the key alone. One whose key no
application holds stays a row that says so. Where several applications hold one
key, each has the row and it says `Tied to several`: the scores are of what carries
the key, and the key does not say which application that is.

### A resource says what was looked for

A list of the capabilities in use is empty both where a bucket uses none and
where nobody looked. So a resource states two lists, or neither:
`product_capabilities`, and beside it `product_capabilities_looked_for`, the
capabilities the library described when the resource was read. The second has no
field in Ardoq. A resource whose document could not be read states neither, and a
property the reader cannot be given, such as one the installed SDK of Oracle Cloud
does not know, was not looked for.

`vw_application_product_capabilities_current` adds them up for an application, a
cloud, a kind of resource and a capability: `In use`, `Partly in use` or
`Not in use`, with at most twenty names of the resources that do not use it.
`Not looked for` is a row of its own and never a capability that is missing.

### Every cloud states the capabilities of a bucket and a managed database

The example library describes both for AWS, Azure, Google Cloud and Oracle Cloud.

- **Amazon RDS**: a listing may leave out the property that shows a capability, so
  each resource of a type the library describes is read by its identifier. A member
  of a cluster, as every Aurora instance is, is not looked at: its cluster holds
  the backups, the standby and the protection from deletion.
- **Azure SQL Database**: the inventory query already returns the document.

- **Google Cloud**: the document the asset search already returns holds them. No
  request is added.
- **Autonomous Database**: the listing ADR 0087 already asks for holds them. A
  database on dedicated infrastructure is not looked at.
- **Oracle bucket**: the search says only its key, so each bucket takes one
  request, made only where the library describes a bucket. At most 2,000 buckets
  and 300 seconds a run, in one order in every run; when the first five are refused
  no more are asked for.
  The reader needs `read buckets in tenancy`, which is read-only. Without it the
  buckets say nothing of their capabilities, one warning names the statement, and
  nothing fails.

A capability may name a second property, `orProperty`, where one product shows it
in two places. Cloud SQL states point-in-time recovery in one field for MySQL and
in another for its other engines. The condition `atLeast` holds for a whole number
that a property reaches, such as the days backups are kept, where zero means off.

### What was not read for now holds the scorecards back

Why a described resource was not read decides what is made of it:

- **It will not be read in the next run either**: the service refuses it, it is past
  the number read, or it is gone. It is `Not looked for`, and the scorecards are
  built from the rest.
- **The next run may read it**: the service did not answer, was busy or failed, the
  300 seconds ran out, or AWS answered with no document. The scorecards of that run
  are held back, as they are for any other input that was not read (ADR 0050).
  Built without it, they would show what the resource fails as corrected.

A tenancy that runs out of time in every run holds its scorecards back in every run.
The log says so. The way out is to take the bucket file out of the library.

### Which rules of the scorecard are judged there

| Rule | Google bucket | Oracle bucket |
| --- | --- | --- |
| REL-02, versions are kept | Yes | Yes |
| REL-03, objects are replicated | No: Google copies by the bucket's location, which is no rule on it | Yes |
| SEC-02, encrypted at rest | No: always so, and a rule nothing can fail lifts every score | No: the same |
| SEC-03, public access is blocked | No: a bucket that says `inherited` does not say what the policy above it decided | Yes |
| SEC-06, access is logged | No: the bucket does not show it whole | No: the same |
| COST-02, a lifecycle rule | Yes | Yes |

### The coverage and the pack

The coverage has two more areas, `scorecard` and `product capabilities`, thirteen
in all. Where the newest run did not score, the area says `Not read`, or `Partly
answered` where a scorecard of an older run is shown. An application no scored
record carries the key of says `Not reported`.

The pack has three more sections: forty-four, from thirty-two views. It asks about
each pillar that could not be assessed, the rules failed, a capability some
resources of a kind use and others do not, and the kinds nobody looked at.

### Who may read them

A scorecard names no resource, so every consumer group reads it. A rule failed
names up to ten resources that fail it, and a capability up to twenty that do not
use it: which bucket is open to the public, which database has no encryption. That
says what may be attacked, and where. Only the exposure readers are granted those
two views, as they are the hosting and the internet exposure of an application, and
the pack gives the two sections to a caller with `intel.read` alone. Any other
caller sees the scores, the coverage and that two sections are withheld.

## Consequences

- A reviewer without Ardoq sees how an application scored, on how much, what it
  fails and what to do about it.
- One question, such as which buckets keep no versions, has one answer for AWS,
  Google Cloud and Oracle Cloud. So has the one on which databases are highly
  available: `high-availability` on AWS, Azure and Google Cloud, `local-standby` on
  Oracle Cloud, whose product is described by its own word.
- **Scores can change.** With the scorecards on and a library that describes the
  buckets, an application on Google Cloud or Oracle Cloud is judged on up to four
  rules it was not judged on before.
- Ardoq gains no field, type, reference or report. The field `Product_Capabilities`
  is now filled for the two clouds.
- An AWS resource whose document could not be read used to carry an empty list. It
  now carries none, so no rule fails on it for want of an answer.
- AWS takes one more request for each database instance where the library describes
  one.
- The scorecard source must be ranked where a deployment brings its own registry
  of survivorship, for `canonical_name` and `entity_type` alone. Otherwise the
  scorecards have no name in the curated data.
- A capability is what a resource's own document shows. A policy above it may
  enforce one the document does not show.

## Not verified live

Everything was tested offline: the views on DuckDB, the clouds on stand-ins whose
documents follow the providers' own definitions, read on 2026-12-29. To be
verified:

- the capabilities of a Google bucket, a Cloud SQL instance, an Oracle bucket, an
  Autonomous Database, an RDS instance and an Azure SQL database, read from the
  clouds;
- that `read buckets in tenancy` is enough for the reader of Oracle Cloud;
- the three views and the two areas on a SQL warehouse.

## Alternatives considered

- **Views over the scorecard tables of the read model.** Those are other tables
  with other grants, and may be switched off. Rejected.
- **Load the library in the Gold task, to tell what was looked for.** A library
  that changes would change what older records mean. Rejected.
- **A row for each resource and capability.** A section shows fifty rows, so any
  application of a normal size would be cut. Rejected.
- **Judge every storage rule on every cloud.** A guess at what an organisation
  policy decided would be a wrong answer stated as fact. Rejected.
- **Say of an Autonomous Database whose key its owner manages.** The field may also
  name a key Oracle manages; this was not verified. Left out.

- **Score without the bucket that did not answer, and say so.** The rule it fails
  would leave Ardoq for a day and come back. Rejected.
- **Call a database of a cluster one without backups.** Its own document shows none,
  because its cluster holds them. Rejected.

## References

- [ADR 0037](0037-product-reference-architectures-from-the-inventory.md),
  [ADR 0039](0039-vmware-product-capabilities.md): the capabilities of a product.
- [ADR 0050](0050-architecture-scorecards-from-one-rules-file.md): the scorecards.
- [ADR 0077](0077-say-what-a-failure-reaches-and-what-the-data-answers.md),
  [ADR 0078](0078-give-a-reviewer-one-pack-for-an-application.md): the coverage and
  the pack.
- [ADR 0087](0087-read-every-cloud-for-the-same-facts.md): every cloud alike.
- Cloud Storage buckets:
  <https://docs.cloud.google.com/storage/docs/json_api/v1/buckets>
- Cloud SQL instances:
  <https://docs.cloud.google.com/sql/docs/mysql/admin-api/rest/v1/instances>
- Oracle Object Storage bucket:
  <https://docs.oracle.com/en-us/iaas/api/#/en/objectstorage/20160918/Bucket/>
- Oracle Autonomous Database:
  <https://docs.oracle.com/en-us/iaas/api/#/en/database/20160918/AutonomousDatabase/>
- Amazon RDS instance:
  <https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html>
- Azure SQL database:
  <https://learn.microsoft.com/en-us/azure/templates/microsoft.sql/servers/databases>
