# 0050. Score each application against the Well-Architected pillars and the cyber resiliency objectives from one rules file

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

The model says, resource by resource, which zones a resource runs in, which
capabilities of its product are switched on, whether code manages it, whether
it has drifted, how exposed it is to known vulnerabilities and whether its
product is still supported. A review board
reads those one field at a time. Nothing adds them up for an application, and
nothing says which published framework a field is evidence for.

Two frameworks are asked for by name.

- The Azure Well-Architected Framework has five pillars: Reliability,
  Security, Cost Optimization, Operational Excellence and Performance
  Efficiency. Source: Microsoft Learn, "What is the Azure Well-Architected
  Framework?"
  (`https://learn.microsoft.com/azure/well-architected/what-is-well-architected-framework`)
  and "Azure Well-Architected Framework pillars"
  (`https://learn.microsoft.com/azure/well-architected/pillars`), read on
  2026-12-18.
- NIST SP 800-160 Vol. 2 Rev. 1, "Developing Cyber-Resilient Systems: A
  Systems Security Engineering Approach", December 2021
  (`https://doi.org/10.6028/NIST.SP.800-160v2r1`), names four cyber resiliency
  goals (Table 2: Anticipate, Withstand, Recover, Adapt), eight objectives
  (Table 3: Prevent or Avoid, Prepare, Continue, Constrain, Reconstitute,
  Understand, Transform, Re-Architect) and fourteen techniques (Figure 1 and
  Table D-2: Adaptive Response, Analytic Monitoring, Contextual Awareness,
  Coordinated Protection, Deception, Diversity, Dynamic Positioning,
  Non-Persistence, Privilege Restriction, Realignment, Redundancy,
  Segmentation, Substantiated Integrity, Unpredictability). Table D-13,
  "Techniques and implementation approaches to achieve objectives", marks for
  each technique the objectives it helps achieve. The publication was read on
  2026-12-18.

Neither framework can be certified from an inventory. Both can be evidenced
from one. Most of the evidence is a field only some sources write, so the
question that decides the design is what an absent field means. The answer
governs every point below: a score is never built on data that is missing.

## Decision

1. Behind `connector.architecture_scorecard.enabled`, off by default, and with
   `ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID` set, a source named
   `ArchitectureScorecard` scores every application of the run
   (`src/ardoq_sync/connectors/architecture_scorecard.py`). It reads no
   system, makes no request and holds no credential: it is built from the
   trees the run has pushed, as the product reference is (ADR 0037).
2. The rules are data, in one file that ships with the package:
   `src/ardoq_sync/architecture/scorecard_rules.json`. A rule has an ID, a
   title, the pillar it counts towards, optionally the technique and the
   objectives it is evidence for, the field it reads, one condition, a weight
   from 1 to 10 and a remediation text. It may be narrowed to sources and
   resource types (`appliesTo`), may name fields and the value of each that a
   resource must carry to be judged (`requires`), may list values that mean
   the field was not assessed, may say how a field that is there and empty is
   read (`blank`), and, for the one check that counts over resources, may
   say that it counts within each resource type (`within`). A rule for a field a later source writes is a new
   entry in the file; no code changes.
3. A condition is exactly one of ten checks: `equals`, `notEquals`, `in`,
   `notIn`, `contains`, `capability`, `distinctAtLeast`, `atLeast`, `atMost`
   and `atMostField`. Text is compared without case and is never split,
   because a name may hold a comma; only `distinctAtLeast` splits a text, and
   only at the one character the rule names as its `separator`. Nothing in
   the file is executed.
4. The file is read strictly (`src/ardoq_sync/architecture/scorecard.py`) and
   fails closed. A key given twice in one object, an unknown key in the file
   or in a rule, a schema version that is not the whole number 1, a pillar,
   technique or objective the frameworks do not name, an objective Table D-13
   does not mark for the rule's technique, a technique with no objective, a
   condition that is not one check, a count that is not a whole number of at
   least 1, an `appliesTo` that is there and narrows nothing, a weight out of
   range, two rule IDs that differ at most in case, more than 200 rules or
   more than 256 KiB refuses the whole file, which stops the run as any
   setting that does not parse does. So does a rule that names a field, a
   source or a resource type nothing writes: the names a rule may use are the
   keys of the attribute registry, the sources and types of the type registry
   and of the product classifier, and the two fields a step writes without an
   Ardoq field (`replicas` and `in_rotation_scope`). A rule that named
   anything else would never be judged and would read as a rule nothing
   fails.
5. An application is what a dog-tag names. Every resource of every pushed
   tree that carries `APMnnnnn` is one of its resources, whatever its source;
   a resource tagged with two applications counts for both. The trees the
   sync derives itself, the scorecards and the product reference, are never
   scored. Nor are two kinds of node inside a scored tree that are not
   resources: a cloud's security finding, which hangs beneath the resource
   it is about and carries that resource's dog-tag (ADR 0048), and the node
   that stands for the internet (ADR 0049). Scored, a finding would count as
   a second resource and be judged by every rule on a field each node
   carries.
6. A rule is judged on a resource only when the rule applies to it, the
   resource carries the rule's field and carries what the rule requires. Each
   of these leaves the resource unjudged, and none of them is a pass or a
   failure:
   - a field the resource does not carry. `blank` speaks only of a field that
     was written and is empty: the repository connector writes its alert
     fields only when it could read the alerts, so a repository with no such
     field has not been shown to have no alert;
   - a value the rule lists as not assessed;
   - a number that is missing or is not a number, on either side of
     `atLeast`, `atMost` and `atMostField`. For the same reason the ServiceNow
     cost roll-up writes an actual or a budget cost only when every row of
     the period gives a usable amount for it. It used to write zero for a
     period with none, and the sum of the rows that had one otherwise, which
     set a part of the spend against the whole budget;
   - a repository's highest alert severity where an open alert has a
     severity the connector does not know: the connector then leaves the
     field out, where it used to write the highest of the others, or an
     empty value that read as no open alert;
   - a capability the product reference library does not describe for the
     resource's product (`capability`). The library says which capabilities
     were looked for; one it leaves out was never looked for, which is not
     the same as one that is not in use. With no library configured no
     capability rule is judged.
   A rule judged on no resource of an application is not assessed for it and
   counts for nothing. Not assessed is never zero and never a pass.
7. A rule's share is the judged resources that pass over those judged. A
   `distinctAtLeast` rule is judged once over the application's resources
   together: they pass or fail as one. With `within` set to `resourceType`
   it is judged once for each resource type instead, and the resources of a
   type pass or fail as one. A score is the weighted mean of the
   shares of the judged rules, from 0 to 100; it is at most 99 while any of
   its rules fails and at least 1 while any of them passes on some resource,
   so rounding never shows a full score beside a failed rule. A pillar or an
   objective with no judged rule has no score and is listed as not assessed.
   The Well-Architected overall score is over every judged rule; the cyber
   resiliency overall score is over the judged rules that name an objective.
   Each scorecard says what share of the rules could be judged at all.
8. The four goals are not scored. Which objectives serve which goal
   (Table D-12) was not verified cell by cell, and a goal score would rest
   on a mapping this project guessed.
9. Which technique a rule is evidence for is the rule author's judgement. The
   publication names the terms; it does not say that a bucket's versioning is
   Redundancy. The file is where that judgement is written down and can be
   argued with. Which objectives a technique may be paired with is not a
   judgement: it is Table D-13, held in
   `src/ardoq_sync/architecture/scorecard_fields.py` and enforced when the
   file is read.
10. The tree has three levels: the set, one scorecard for each application
    and one finding for each rule the application fails. A scorecard is named
    after the application's CMDB record where there is one and carries the
    application's dog-tag, so the CMDB's existing application link reaches
    it. A finding carries the rule, the counts of failing and judged
    resources, at most ten failing names and the remediation text.
11. The scorecards are built after every other tree of the run, the product
    reference included, from the trees as pushed with their posture fields.
    When a source with a tree failed, was held back by a breaker or was left
    out, they are not built and what Ardoq holds is kept. A source that was
    read whole and has no tree, because it holds nothing in Ardoq and nothing
    now or because its records are synced as a flat catalogue, has nothing to
    score and does not hold the scorecards back. They are not built either
    when the run could not load a field a rule reads, because that field is
    then absent, an absent field is not assessed, and the finding it held
    would go with nothing fixed. Three things say so: a posture step that
    failed marks its fields unsettled on each node (ADR 0033), and a mark
    for a field a rule reads on a scored resource withholds; a source may
    report the inputs it was asked for and did not load, which the
    repository connector does for its alert fields when the alerts are
    switched on and could not be read; and the rotation posture reports a
    view it tried and failed to read. An application the view was read for
    and holds no row of is not a failed read, though the step marks it the
    same way, so for the rotation fields only the report counts. A failed
    read of HCP Terraform, which says what code manages (ADR 0042), is a
    source with a tree that failed and withholds as one. The run logs which
    field it lacked. More than 5,000 applications fails the source. The connector lets the trees go as soon as it has read
    them.
12. Three component types and 34 fields are in the default registries
    (`src/ardoq_sync/architecture/scorecard_fields.py`), and the workspace
    role `architecture_scorecard`, "Architecture Scorecards", is in the
    blueprint. The scorecards are switched on like a product, `scorecard`,
    which the flag turns on for the readiness audit and
    `ardoq.readiness.servicenowProducts` names for the bootstrap: the three
    component types, the fields, the three reports, use case `UC-22`, the two
    heat maps and the dashboard charts are wanted only with it. With the flag
    off a tenant is asked for nothing it was not asked for before, and the 34
    fields are withheld from the sync's defaults
    (`src/ardoq_sync/sync/gated_defaults.py`), so the sync neither writes nor
    empties a field of the same name that a workspace keeps by hand. One of
    the fields, `Scorecard_Scored_At`, is the start of the run that built the
    scorecard, taken from the run's ID and not from the clock when the node
    is written, so one run gives one tree. A scorecard that later runs could
    not rebuild keeps it, which is how a stale one is told from a fresh one.
    The share of the rules that could be judged is a column of both
    scorecard reports and a chart beside the scores on each dashboard. The
    techniques evidenced are those of the rules the application passes; a
    rule it fails is evidence of nothing.
13. A run that pushed scorecards publishes them to the Unity Catalog read
    model as two append-only tables, read through `v_architecture_scorecards`
    and `v_architecture_scorecard_findings`. Both views show the newest run
    of the scorecards table, so a run in which every application passes,
    which writes no finding, clears the findings of the run before it. The
    findings are written first and the scorecards only once they are in. The
    rows are taken from the tree before the run lets its trees go. The two
    tables and views are created by the first run that publishes scorecards
    and by no other, and a failure to create or write them fails that publish
    alone. The scorecard tree stays out of the canonical model, as the
    product reference does: a scorecard is a statement about an application,
    not a part of the estate to resolve, match and count. The newest run is
    the greatest run ID, as it is for the view of the enabled sources. A run
    ID is the run's start to the second and a random suffix, and the tables
    hold no other time of the run, so two runs started in one second would
    be ordered by the suffix. The sync job runs one run at a time
    (`max_concurrent_runs = 1`) and a run lasts longer than a second, so
    this is a known limit and no column was added for it.
14. Three rules read more than one field or more than one resource, and say
    so in the file:
    - "Each kind of running resource spans more than one zone" counts the
      distinct zones of an application's resources of one type together,
      and each type that has a resource to count must itself reach the
      number: a database in one zone is not made redundant by a scale set
      in two. It counts only a resource whose `active_state` is `ACTIVE`
      (`requires`), so a zone that holds only stopped or standby resources,
      or ones whose state could not be read, is not counted. It reads only
      AWS, Azure, Google Cloud and OCI. Only those write a zone, or a comma-joined list of
      zones, as a resource's hosting unit; VMware writes a cluster and a
      host there, Ansible a host, ServiceNow a rack and Kubernetes a
      cluster, and none of those is read as a zone.
    - "Site rotation is up to date" passes an application that is compliant
      or due soon, does not judge one with no active workload, and judges
      only an application the rotation view holds to a rotation interval.
      The rotation posture step reads that from the view as
      `in_rotation_scope` (ADR 0033) and writes it on the node without an
      Ardoq field. The SQL warehouse returns a BOOLEAN as the text `true` or
      `false` in the result format the sync asks for, which a statement on
      the test workspace confirmed on 2026-12-18 (`docs/testing.md`), and
      the step reads that text; a value that is neither is no scope,
      and the rule is not judged.
    - "Spend is within budget" is judged only where both amounts were
      recorded for every cost row of the period.
    One rule reads what a cloud's own security service reports (ADR 0048):
    "No critical or high security finding is open" fails a resource whose
    highest open finding is critical or high. It is judged only on a
    resource whose findings were read this run (`security_findings_status`
    is `Reported`) and none of whose findings has a severity the mapping
    does not know (`security_findings_unknown` is 0). A resource that says
    `Not reported`, one of a run with the findings off, and one with a
    finding of unknown severity are not assessed, never a pass; the last
    of these gives up a failure where a critical finding sits beside an
    unknown one, because a rule holds one condition. A cloud whose findings
    could not be read this run says `Not reported` on its resources, so the
    rule is not assessed for them and its finding goes; the scorecards are
    not withheld for it, because a resource the service does not speak for
    says the same in every run. No rule reads network exposure (ADR 0049):
    its fields say whether and how the internet reaches a resource, not
    whether a control stands on the way, and being reachable is not by
    itself a failure.
    No rule reads the dog-tag. Only a tagged resource is scored, so its tag
    is valid by construction, and a rule on it would be a pass given to
    every application.

## Consequences

- 2026-12-19: ADR 0051 adds a 26th rule, `SEC-11`, an 11th for Security: a
  data store states a classification. It is not assessed where the data store
  stamps are off or the resource is no store.
- The packaged file holds 25 rules: 6 for Reliability, 10 for Security, 3 for
  Cost Optimization, 4 for Operational Excellence and 2 for Performance
  Efficiency. They read zones, product capabilities of AWS, Azure and VMware
  products, Kubernetes replicas, rotation, vulnerability and life cycle
  posture, repository alerts, cloud security findings, cost against budget,
  management by code,
  Terraform drift and module currency and declared drift. The thirteen
  capability rules name capabilities of the example library; an operator's
  library that leaves one out leaves its rule not assessed.
- Seven of the fourteen techniques have a rule. Coordinated Protection,
  Deception, Diversity, Non-Persistence, Privilege Restriction, Realignment
  and Unpredictability have none, because nothing in the model is evidence of
  them yet. Six of the eight objectives have a rule; Transform and
  Re-Architect are always not assessed.
- The reports "Well-Architected Scorecard", "Cyber Resiliency Scorecard" and
  "Scorecard Findings by Pillar", use case `UC-22`, the viewpoints
  "Well-Architected Heat Map" and "Cyber Resiliency Heat Map", and charts on
  the review board's, the CTO's, the CISO's and the FinOps dashboards are in
  the use-case catalogue, each wanted only with the scorecards on.
- A ServiceNow application or CI carries an actual cost, or a budget, only
  when every cost row of its latest fiscal period gives a usable amount for
  it. Otherwise the field is left out, where it was 0 or a partial sum, and
  Ardoq's field is emptied. This holds with the scorecards off too.
- A repository with an open alert whose severity the connector does not know
  carries no highest severity, where it carried the highest of the others or
  an empty value. A severity is read whatever its case. This holds with the
  scorecards off too.
- A run that cannot load an input a rule reads keeps the scorecards of the
  run before, however long that lasts: alerts switched on for a token that
  may not read them withhold the scorecards in every run until the token is
  fixed or the alerts are switched off. `Scorecard_Scored_At` shows the age.
- A rule for a resource type or a field of the operator's own needs the type
  or the field in the operator's registries first; until then the file that
  names it is refused.
- A run that read every source whole and found no application to score
  says so: it writes one row to the scorecards table that names no
  application, which makes it the newest run, so both views show nothing and
  the scorecards of applications that are gone do not stay on show. The
  scorecards view leaves that row out. A run that could not read every source
  whole pushes no scorecard tree and writes nothing, so the views go on
  showing the last whole run.
- The API's identity is granted neither view: no endpoint reads them, and
  they exist only once a run has published scorecards. A person reads them
  with `USE CATALOG` on the catalog, `USE SCHEMA` on the sync's schema
  (`UNITY_CATALOG_SCHEMA`) and `SELECT` on `v_architecture_scorecards` and
  `v_architecture_scorecard_findings`, granted by an operator after the first
  such run.
- What the scorecards add to the use-case catalogue is kept as rows in
  `src/ardoq_sync/architecture/scorecard_use_cases.py`; the catalogue reads
  them.
- A score is evidence read from configuration. It is not a certificate of
  compliance with either framework, and the view comments say so.
- An application whose sources write few of the fields has a score that rests
  on few rules. The live run made this plain: an application scored 100 on
  one rule of 24. The assessed share is on every scorecard for that reason,
  and a reader should rank by score only among applications with a like
  share.
- The scoring was run on 2026-12-18 over the trees the shipped AWS, Azure,
  Google Cloud and ServiceNow sources read from the test estates, with the
  product capability library on. Three applications were scored. The first,
  of 44 resources, scored 52 overall for the Well-Architected Framework
  (Reliability 0, Security 75, Cost Optimization 0, Operational Excellence
  and Performance Efficiency not assessed) and 38 for cyber resiliency, with
  11 rules judged and 7 failed; its one kind of running zonal resource is in
  one zone, which fails the zone rule. Counted over all of its zonal
  resources whatever their state, as the rule was first written, the same
  application had passed it and scored 65 and 56. The second, of 8
  resources, scored 100 on one rule. The third, of 3 resources, scored 53
  and 30.
- Not seen live: the rules that read VMware, Kubernetes, repository,
  rotation, cost and Terraform fields, none of which the trees of that run
  carried, and the rule on cloud security findings, the twenty-fifth, which
  was added after it; the push to an Ardoq tenant; and the read-model publish, which
  needs the job's volume. Each is unit-tested.
- A rule file outside the package, goal scores, and an API endpoint for the
  scores are not built.

## First note, 2026-12-19

Two things the decision said of the rule on cloud security findings erred
towards a higher score, and are changed.

1. A critical or high finding that is known now fails the rule whatever else
   is not known. The rule required `security_findings_unknown` to be 0 before
   it judged a resource at all, so a critical finding beside one of unknown
   severity was not assessed. A rule may now also say what a resource must
   carry for a pass to stand (`passRequires`, fields and values as in
   `requires`). A resource the rule fails, fails; a resource it would pass
   that does not carry what a pass requires is not assessed. The rule moves
   the count of unknown findings to `passRequires`, and the status with it
   (the fourth item): findings of unknown severity alone, or beside ones
   that are medium or lower, are still not assessed, never a pass.
   `passRequires` is refused on a `distinctAtLeast` rule, which has no one
   resource to ask, and a field may be in `requires` or in
   `passRequires`, not in both. Its fields are checked against what is
   written, as every other name in the file is.
2. A findings read that failed no longer drops the scorecard finding. The
   findings step said `Not reported` both on a resource its service did not
   speak for and on every resource when the service gave no list this run
   (ADR 0048), and nothing on the node told the two apart. Each cloud
   connector now reports, for the run and not on any node, that its findings
   read failed (`FindingsReader` in
   `src/ardoq_sync/security_findings/attach.py`): the service did not
   answer, answered something the reader does not know, could not be read
   whole, or the mapping file could not be used. That report is an unloaded
   input like the repository alerts of decision 11, so the scorecards are
   not built and what Ardoq holds is kept. A read that succeeded and did not
   speak for a resource is not a failure, and the scorecards are built.
3. A cloud whose findings service is not there for the account is not a
   failed read. An account under a policy that denies the service, a project
   the service is not activated for and a tenancy with it disabled answer
   the same in every run; counted as failures they would withhold every
   scorecard for as long as the findings flag is on. The findings readers
   now tell that answer from a service that did not answer (ADR 0048, first
   note). The resources say `Service not enabled`, a status of its own, as
   does a resource a read that succeeded did not speak for; the
   rule passes only on `Reported`, and they carry no severity, so it is not
   assessed for them; nothing is
   reported as unloaded and the scorecards are built. Only an answer the
   reader knows counts: a timeout, throttling, a server error, a malformed
   answer and any refusal it does not recognise are failed reads.
4. Only a pass needs the findings reported whole. The rule no longer
   requires `security_findings_status` `Reported` before it judges; it
   names it in `passRequires`, beside the count of unknown findings. A
   resource with no findings field is still not judged, because the rule's
   own field is absent. The difference is an AWS account with the hub in
   some of its regions (ADR 0048, second note): its resources say
   `Partly reported` and carry what the regions read hold, so a critical or
   high finding that was read fails the rule, and a resource with none is
   not assessed, never passed, because a region that was not read may hold
   one. One region that does not answer withholds the scorecards.

A findings service that keeps failing, with the findings flag on, withholds
the scorecards in every run until it answers or the flag changes, as alerts
a token may not read do. The run's warning names the field, and
`Scorecard_Scored_At` shows the age of what is kept.

## Note, 2026-12-29: the scorecards are in the curated data

The scorecard tree no longer stays out of the canonical model.
[ADR 0090](0090-give-the-review-the-scorecards-and-the-product-capabilities.md) stages it
as a source with a class of its own, so that a review without Ardoq shows it. It is
still no part of the estate: it is matched, related and counted with nothing. The
two views of the read model stay as they are. The rules on versions and on a
lifecycle rule are now judged on the buckets of Google Cloud and Oracle Cloud too,
and those on replication and public access on the buckets of Oracle Cloud, which can
change the scores of an application that runs there.

The capabilities are an input like the others now. Where a source could not read a
resource the library describes, for a reason that may pass, it names
`product_capabilities` as not loaded and the scorecards are held back. A refusal
holds nothing back: those resources are not assessed.
