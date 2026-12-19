# 0048. Read each cloud's security findings onto the resources they name

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

The Azure, AWS, Google Cloud and Oracle connectors show what runs where. None
says what the cloud's own security service has found wrong with it: Microsoft
Defender for Cloud, AWS Security Hub, Google Cloud Security Command Center and
Oracle Cloud Guard each hold findings keyed by the ID of the resource they are
about, which is the ID the inventory already holds.

On 2026-12-18 each service was asked, read-only, in a live account. The Azure
subscription, with every paid plan off and the free foundational posture plan
on, answered both Resource Graph queries with an empty list: its default
initiative had been assigned the day before. AWS refused `GetFindings` with an
explicit deny in a service control policy of the organisation. Google Cloud
answered 404 for the project's findings because Security Command Center is not
activated for the project, and 403 at the organisation. Oracle answered 404
because Cloud Guard is disabled in the tenancy. No plan was turned on and no
permission was changed to get further, so no live finding was seen, and three
of the four accounts showed what the common case will be: the service is off or
closed to the identity.

## Decision

1. Behind `feature.cloud_security_findings.enabled`, off by default, each cloud
   connector makes one more read after it builds its tree, with the credential
   it already holds (`src/ardoq_sync/security_findings/`). There is no findings
   source, no new setting and no new credential. With the flag off no findings
   client is built and no call is made.
2. The reads, each of open findings only and each bounded to 200 pages
   (2,000 a region for AWS, whose records are cut down to the mapped parts as
   they are read):
   Azure, the unhealthy assessments in Resource Graph's `securityresources`
   table and the subscription's secure score; AWS, `GetFindings` of Security
   Hub in each region the connector reads, record state `ACTIVE` and workflow
   status `NEW` or `NOTIFIED`; Google Cloud,
   `GET /v2/projects/{project}/sources/-/findings` of Security Command Center
   with a filter and a field mask, through `create_session_with_retries()` to
   a validated URL with redirects refused; Oracle, Cloud Guard's active
   problems of the tenancy and its compartments, with access level
   `RESTRICTED` so that a compartment closed to the identity refuses the
   read instead of being left out. No call writes to a cloud. An empty Azure
   answer counts as read only when a second query counts at least one
   assessment of any status: a subscription nothing has evaluated yet is not
   a clean one. The count is taken for each subscription: with none named
   one answer covers every subscription the identity reads, and a resource
   says `Reported` only when its own holds an assessment. An empty Security
   Command Center answer counts only when the project holds a finding of any
   state, since the documentation does not say what a service that produces
   nothing answers.
3. One mapping file, `src/ardoq_sync/security_findings/mappings.json`, says for
   each cloud where a finding's ID, resources, title, severity, status,
   standard, control and dates are, which words mean open and which severity
   word is which of `Critical`, `High`, `Medium`, `Low` and `Informational`.
   A word it does not name, compared without regard to case, makes the
   finding `Unknown`: open, counted in a field of its own and logged, never
   dropped. A title, standard or control loses control characters and
   terminal escape sequences before it is kept, and an AWS finding is named
   by its security control ID or generator ID before its free-text title.
   Nothing else of a finding reaches the model: no description, remediation or
   evidence. The Azure query and the Google field mask ask for those parts
   only.
4. A finding is matched to a resource by its cloud's identity: the Azure
   resource ID, the whole AWS ARN, the Google Cloud full resource name and its
   aliases, the Oracle OCID. An AWS resource the inventory holds without an
   ARN is matched by the ARN's last part only when the ARN's service and
   resource type are the node's and, S3 excepted, its account and region are
   the node's. A shared name alone matches nothing, and neither does a
   finding whose resource ID is no ARN.
5. Every resource of a cloud whose findings were read says `Reported`, how many
   findings are open, how many at each severity, the highest severity (`None`
   when nothing is open) and the age in days of the oldest. The open findings
   that name no resource of the tree are counted on its root.
6. An open finding whose severity the mapping file names (`Critical`, `High`)
   is a node under its resource, typed `Security Finding`, at most 25 for each
   resource, worst first. Its ID is its resource's ID and a digest of the
   finding's ID, so two reads give the same nodes. It carries its resource's
   application tags.
7. An application sees its findings through its resources: a report groups the
   finding components by application tag, and a viewpoint walks application,
   resource, finding over the references the model already has. No count is
   written on the application's own component, which belongs to another
   source's workspace.
8. A service that is off, refuses the identity, cannot be reached, answers
   something that is no list of findings or runs past its bound leaves every
   resource of that cloud saying `Not reported`, with no count and no finding
   node, and logs one sanitized warning. It never fails the source. A mapping
   file that does not parse leaves every tree as it was and logs an error.
9. The fields, the component type, the use case UC-20 with a report and a
   broadcast for each cloud workspace, the viewpoint "Cloud Security
   Findings" and four charts on the CISO dashboard are described in
   `src/ardoq_sync/security_findings/catalog.py`, which imports nothing; the
   default registries, the blueprint and the use case catalogue each take
   their part from it. They belong to the product `findings`, wanted as the
   ServiceNow products are (ADR 0032): from the flag in the engine, from
   `ardoq.readiness.servicenowProducts` in the bootstrap. With it off the
   blueprint and the readiness audit are what they were, and the fields are
   none of the sync's defaults (`src/ardoq_sync/sync/gated_defaults.py`): a
   field of that name kept by hand is neither written nor emptied.
10. A finding's component in Ardoq is owned by `<source> security findings`,
    not by the cloud's resources. The source's deletion breaker counts
    neither a finding component nor its absence. A run that read the service
    whole deletes, in that run, the finding components it no longer reads,
    unless the source's deletions are withheld; a run that says
    `Not reported`, or one with the flag off, leaves every existing finding
    component and its orphan mark alone. A finding component under a
    resource that is deleted goes with it; one under a resource that is
    missing this run, or that says `Not reported`, keeps that resource's
    grace period. An environment that missed deletes loses, when it is
    reached again, the findings the tree no longer holds, and a resource it
    deletes late takes its findings along.
11. A finding's node gets no data quality score: it has no owner or region of
    its own to ask. In the canonical model its record is of the class
    `SECURITY_FINDING`: never matched to another record, given no CSDM class
    and not an entity of the estate. Like a risk or a reference pattern it is
    an entity of its own, so `vw_canonical_entity_current` shows it and
    `vw_fact_entity_relationships_current` shows it under its resource. It is
    in nothing that measures the estate: the data quality scorecard, the
    dimension scores and the risk posture leave it out as they leave those
    out, and, because findings are many to a resource where risks are few, it
    is also left out of `mv_estate_and_provenance_health` and of the entities
    the data quality exceptions are raised on, where a finding would repeat
    the dog-tag exception of its resource. When a finding closes its entity
    ends as that of any record that went: `STALE` once its record has been
    gone seven days, and never deleted.
12. In Databricks the findings are read through two Gold views
    (`src/ardoq_sync/canonical/security_findings_views.py`):
    `vw_security_findings_current`, one row for each finding published as a
    record with the resource it is on, and
    `vw_security_finding_counts_current`, one row for each resource the
    findings were asked for with its counts. Each row names the resource's
    source record ID, name, type, provider and application key
    (`dog_tag_apm`). They are unconditional like every other Gold view: the
    canonical job reads no feature flag and refreshes them with the rest, and
    while the flag is off the sync stages no finding, so both are empty. A
    cleansed row outlives its record until retention removes it, so both
    views read each cloud's newest batch only: a finding that closed is not
    shown, and a cloud whose read was held back shows its last whole read.
    The exposure reader groups alone are granted them
    (`infra/terraform/databricks.tf`). The API and the MCP server do not
    serve findings yet.

## Consequences

- A security architect sees in Ardoq, on each cloud resource, what its cloud
  found wrong, and can walk from an application to its critical and high
  findings.
- The identity of each connector needs one more read permission:
  `Microsoft.Security/assessments/read` (part of Reader),
  `securityhub:GetFindings`, `securitycenter.findings.list`, and
  `read cloud-guard-problems` in the tenancy. An operator grants it; until
  then the cloud says `Not reported`.
- Security Command Center gives a project nothing until it is activated for
  the project or its organisation.
- A resource that says `None` was heard and is clean; one that says
  `Not reported` was not heard. A report that counts clean resources must
  filter on `Reported`.
- Each run sends every open critical and high finding as a component; a
  finding that closes is removed by the next run that reads the service
  whole, audited as `aligner.replaced.removed`.
- A cloud that stops answering keeps the findings Ardoq last held, under
  resources that now say `Not reported`. The findings view then shows none
  for that cloud, and the counts view says `Not reported` for its resources:
  a count of findings read from the views must be read with that status.
- The findings view holds what is published as a record, critical and high
  by default; lower severities are in the counts view only.
- Every record shape is from the vendor's documentation or SDK model and none
  was seen live. The mapping file is where a difference found later is
  corrected.

## Alternatives considered

- **A findings source with its own workspace.** Every finding would need a
  cross-workspace reference to its resource and each cloud credential would be
  held twice.
- **A source declared in a mapping file (ADR 0041).** Three of the four
  services are SDK calls, not paged HTTP listings read with a token.
- **Every finding as a component.** A benchmark raises dozens of low findings
  on each resource; they are counted instead.
- **Counts written on the application.** The cloud connectors do not own that
  component; Ardoq's report groups by it.
- **Failing the source when the findings cannot be read.** The inventory is
  worth pushing without them, and most accounts will start in that state.
- **Turning a service on to test it.** It changes an account's plan or
  permissions, which the sync never does and this work did not do.
