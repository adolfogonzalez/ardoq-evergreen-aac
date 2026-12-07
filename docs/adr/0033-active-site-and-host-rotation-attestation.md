# 0033. Record where each application is active and keep signed proof that it rotated

- **Status:** Accepted
- **Date:** 2026-12-06

## Context

Operational resilience rules ask a regulated firm two things about each
important application. Where is it running now: which region, datacenter, zone
and hypervisor host carries its active workloads, as distinct from stopped
machines and passive replicas. And has it been moved to its alternate region,
site or host on a schedule, stayed there long enough to show that it holds, and
come back, with a record kept for years that cannot have been altered. SEC
Regulation SCI (17 CFR 242.1001, 242.1004, 242.1005), the Sound Practices of
SR 20-24 and the FFIEC booklet, NIST SP 800-53 (CP-4, CP-6, CP-7, AU-9, AU-11),
DORA (Regulation (EU) 2022/2554 Articles 11, 12, 24 and 25, Delegated
Regulation (EU) 2024/1774 Article 25) and NIS2 Article 21(2)(c) each ask some
form of both.

The platform could answer neither:

- The cloud connectors dropped a resource's power state and replication role
  while they read it, the VMware connector kept the host of a virtual machine
  out of its fields, and a ServiceNow configuration item held its operational
  status as a number. A stopped standby and a running primary looked the same.
- A vCenter ESXi host and its ServiceNow configuration item, hardware asset,
  rack and location never met: the connector bound `vm-<digits>` identifiers
  only, bound no ESX or chassis server by FQDN, read none of the relationship
  types that say what a machine is virtualised by or racked in, and took no
  location from an asset.
- Nothing kept history. Bronze rows expire after 35 days, Silver rows are
  overwritten, a relationship is removed after 400 days, `dim_entity` records
  no change of an application when its machines move, and `DR_Plan_Verified` is
  a checkbox a person ticks (ADR 0031).

Five concerns already have an owner, and each keeps it: the survey answer
`DR_Plan_Verified` (the workspace owner), designed recovery targets
(`nfr-resiliency`, `ResiliencyProfile`, the reference patterns), whether what
runs matches what was declared (drift, ADR 0019), hardware life cycle, licensing
and confirmed vulnerabilities (ADR 0032), and the current entity with its
history (ADR 0015).

No cloud account, vCenter, ServiceNow instance, Ardoq tenant or Databricks
workspace was available to this work.

## Decision

- **One flag, off by default.** `feature.site_rotation_attestation.enabled`
  gates what the connectors read and stamp, the six bridges below, the posture
  step and the `UC-17` requirements. The canonical job reads no flag: its
  ledgers and views are created either way, so their grants hold, and stay
  empty with the flag off because no source then supplies an `active_state`.
  With the flag off every connector sends the requests it sent before and
  builds the same tree.
- **Placement comes from responses already fetched.** Each connector hands
  what it holds to a pure function of `connectors/active_placement.py`, which
  returns `active_state` (`ACTIVE`, `STANDBY`, `STOPPED` or `UNKNOWN`),
  `hosting_site` and `hosting_unit`. Azure keeps ten more leaves while it
  prunes a resource's properties, GCP adds `state` to its search's read mask,
  OCI keeps two more attributes of a search result, and ServiceNow names six
  more fields in a request it already makes. No request is added for a
  resource and no URL from a payload is followed.
- **An unread state is `UNKNOWN`, never `ACTIVE`.** A resource whose response
  holds none of the named signs takes part in no placement. Where signs
  disagree, `STOPPED` beats `STANDBY` beats `ACTIVE`.
- **AWS reads more than one region when asked.** `AWS_ADDITIONAL_REGIONS`
  names at most ten regions, each read in the same run under its own root
  `aws-<region>`. The primary root is `aws-<AWS_REGION>` already, so no node ID
  changes. The setting is independent of the flag and empty by default.
- **Six bridges join vCenter to ServiceNow, with the flag on.** Identifiers of
  the shapes `host-<digits>`, `domain-c<digits>` and `datacenter-<digits>` bind
  a configuration item to the VMware resource of that identifier; ESX and
  chassis servers are bound to an Ansible host by FQDN; six more relationship
  types are read (`Virtualized by::Virtualizes`, `Registered on::Has
  registered`, `Instantiates::Instantiated by`, `Members::Member of`, `In
  Rack::Rack contains`, `Rack::Racked in`); a hardware asset gives its location
  and rack to an item that has none (with the hardware flag of ADR 0032 also
  on); a virtual machine keeps its host, cluster and datacenter in its fields;
  and `ServiceNow` comes last among the sources of an entity's `region`,
  supplying its `hosting_site`. The stored `operational_status` of an item is
  not changed.
- **A workload belongs to an application by its dog-tag.** A workload is a
  current, active entity whose `active_state` is `ACTIVE`, which is not itself
  a Business Application, and whose primary `dog_tag_apm` is the
  application's. Relationships are not walked. The architecture source does
  not supply the three placement attributes, so a model node hydrated from its
  runtime resource is not a second workload.
- **Five canonical attributes.** `active_state`, `hosting_site`,
  `hosting_unit`, `rotation_max_interval_days` and `rotation_min_soak_hours`
  survive with provenance like every other. The three placement attributes
  and their provenance are left out of the row hash of `dim_entity`: where an
  entity is active is the ledger's to remember, not a new version of the
  entity.
- **A model may declare the obligation.** A schema v2 element, or a CALM
  `ardoq-sync/governance` decorator, may carry a closed `rotation` block:
  `rotationGranularity`, `maxRotationIntervalDays`, `minSoakHours` and
  `rotationTargets`. A policy rule of kind `workload-rotation` fails a system
  of a listed tier that declares none, or declares too little. Its default
  tiers are empty, so it checks nothing until a policy file names tiers. It is
  evaluated offline, in Python; a waiver is a time-boxed `policyExceptions`
  entry.
- **Two append-only ledgers in Gold.** For each batch Task 5 appends to
  `fact_app_active_placement` where every application's active workloads run,
  and compares that with the last earlier batch that held the application. A
  site that is newly active is a move to it; a site that drained while another
  carries on is a move from it; an unchanged set records nothing. The same
  comparison is made of zones when no site moved and of ESXi hosts when
  neither did, and only the highest level that changed is written to
  `fact_app_site_rotations`: `REGION_FAILOVER`, `DATACENTER_SWITCHOVER`,
  `ZONE_ROTATION` or `ESXI_HOST_ROTATION`. The first batch that holds an
  application records no move. The kind of a site is `REGION` when the state
  came from Azure, AWS, GCP or OCI and `DATACENTER` otherwise, read from the
  attribute's provenance.
- **Soak only grows, and then stops.** A move starts with a soak of 0.0
  hours. Each later batch that still finds its destination active, with no
  later move of that level or a higher one, moves `last_confirmed_at` to that
  batch's time. The first batch that does not freezes the soak for good. A
  failback is a row of its own.
- **A short switchover is bracketed by two sync runs.** A run started through
  `POST /api/v1/sync-runs` with the affected sources is a batch like any
  other, so one after cutover and one just before failback record both moves
  and the time between them. No connector reads an event log.
- **A move is written only after its proof.** The moves and the frozen soaks
  of a batch go into a `site_rotation` envelope, source `GoldSiteRotation`,
  written once and read-only, with a SHA-256 digest and an HMAC-SHA256 made
  with `CANONICAL_EVIDENCE_SIGNING_KEY` and no other key (ADR 0021). Each row
  keeps the ID and digest of the envelope that holds it. A busy batch is split
  into envelopes of 500 rows, so neither a file nor a statement parameter
  grows with the estate. Without the key or a store neither ledger is written,
  the step audits `canonical.rotation.skipped`, and the first batch after a
  key is set is a clean baseline. The batch's placement rows are appended
  last, so a batch whose moves were not written is never compared with.
- **Only the newest batch is placed.** Placement is read from the entities as
  they are now, so a batch replayed after a later one was reconciled is left
  as it was and audited as skipped. A batch reconciled twice adds no row.
- **Retention of its own.** `CANONICAL_ROTATION_RETENTION_DAYS` (default 2555,
  365 to 3650) bounds both ledgers; the 35-day and 400-day windows do not
  apply. When entities merge the rows that name the merged entity are
  re-pointed to its survivor.
- **Three views, three findings and a tenth metric view.**
  `vw_fact_app_active_placement_current`, `vw_fact_app_site_rotations_current`
  and `vw_app_site_rotation_compliance`, which gives each application one
  status, the first that holds of `NO_ACTIVE_WORKLOAD`, `OVERDUE`,
  `NEVER_ROTATED`, `SOAK_INSUFFICIENT`, `DUE_SOON` and `COMPLIANT`. The
  interval is the element's own when declared, else
  `CANONICAL_ROTATION_TIER1_SLA_DAYS` (180) for a tier 1 application, else
  `CANONICAL_ROTATION_SLA_DAYS` (365); the minimum soak is the element's own,
  else `CANONICAL_ROTATION_MIN_SOAK_HOURS` (4). The status looks at site
  moves only; host rotation has columns and a finding of its own. The data
  quality view reports `OVERDUE_APP_SITE_ROTATION`,
  `OVERDUE_ESXI_HOST_ROTATION` and `UNCONFIRMED_SHORT_SOAK_ROTATION`,
  twenty-seven codes in all. `mv_app_site_rotation_posture` counts
  applications by status, criticality and site kind.
- **`sync.read` reads all of it.** Placement holds no vulnerability or
  exploit intelligence, so no view, finding, endpoint or tool needs
  `intel.read`. A ledger row and an envelope hold identifiers, dog-tags, site,
  zone and host names, times and soak figures: never an address, a credential
  or a resource payload.
- **Ardoq shows the ledger as the last canonical run left it.** With the flag
  on a posture step reads the compliance view once a run and stamps each
  Business Application, and each declared software system that carries an
  `APMnnnnn`, with `active_sites`, `active_hosts`, `last_rotation_at`,
  `rotation_compliance_status` and `days_since_last_rotation`. When the view
  cannot be read, or holds no row for the application, the five are marked
  unsettled and Ardoq keeps what it holds. No survey answer field is written.
- **`UC-17` joins the catalogue**, "Automated Site, Region and Host Rotation
  Governance", with the report "Workload Rotation Posture", gated by the
  product `rotation`. The bootstrap, which reads no flag, takes the product
  from `ardoq.readiness.servicenowProducts`; the list's name is historical.
- **The API and the MCP server gain two reads each.** `GET
  /api/v1/site-rotations` and `GET /api/v1/site-rotation-compliance`, and the
  tools `list_app_site_rotations` and `get_app_site_rotation_compliance`. The
  API names the two views, their columns and their vocabularies itself, held
  equal to the canonical model's by a test, because it imports nothing of the
  canonical package. The MCP package keeps its eleven files. Terraform grants
  the API principal `SELECT` on the three views and the metric view.

## Alternatives considered

- **A detail call for each resource.** Thousands of calls a run, against the
  rule that a source is read by its bulk interface.
- **Reading provider event logs for the moment of a switchover.** New
  permissions for every source, and connectors that are no longer stateless
  readers.
- **Defaulting an unread state to `ACTIVE`.** Every pilot-light replica of a
  type without a state field would count as serving.
- **One AWS root for all regions.** Every node ID would change and trip the
  deletion breaker.
- **Comparing each workload's own site.** A replaced or scaled machine would
  read as a rotation.
- **A share threshold for a move.** A number nobody can justify to an
  examiner.
- **Measuring soak to the failback batch.** It would credit time nobody
  observed.
- **Unsigned rotation rows, as data quality scores may be.** Acceptable for a
  score, not for an attestation.
- **One envelope for each move.** Thousands of files on a busy batch.
- **Writing `DR_Plan_Verified` from the ledger.** A survey answer is a
  person's statement; the ledger is an observation, and the two are shown side
  by side.
- **A status over every kind of move.** A host move would make an application
  that never left its datacenter compliant.
- **A second switch in the canonical job's environment.** Two switches that
  can disagree.
- **A second product list in the bootstrap.** Two lists with one meaning.

## Consequences

- An examiner's question "when did this application last run from its
  alternate site, for how long, and when did it come back" is answered by two
  reads under `sync.read`, each row naming an envelope whose digest and
  signature can be recomputed offline.
- A switchover that begins and ends between two batches, with no sync run in
  between, is not seen, and no row is invented for it.
- A move is timed by the sync runs that observed it, not by the moment an
  operator moved the workload. The soak is a lower bound.
- The Ardoq fields are one canonical run behind the estate.
- An estate whose sources report no state has placement for none of its
  applications: `UNKNOWN` takes no part.
- The first canonical run on this version adds five columns to
  `canonical_entity`, rewrites each row once because its provenance gains the
  five attributes, and opens one new version of each `dim_entity` row, because
  the provenance part of the row hash now leaves the placement attributes out.
- Turning the flag off keeps the ledger rows and the envelopes. The canonical
  job goes on removing rows past retention whichever way the flag is set, while
  it has its signing key and an evidence store.
- The placement and rotation logic is split over seven modules, each under
  400 lines: the set comparison and soak arithmetic have a module of their own
  (`canonical/site_rotation_moves.py`) beside the ledger and its views.
- `canonical/genie_ontology.py` gains a short loop that certifies the three
  views, beyond the shared registry tuple entries.
- Not verified against a live system: the response fields each connector
  reads for a state and a zone, the words vCenter and IBM ACE use for a state,
  the `operational_status` choices and the six relationship type names of a
  ServiceNow instance, the identifier shapes Discovery stores, the ledger
  statements, `timestampdiff`, `from_json` over a statement parameter and the
  metric view on a Databricks SQL warehouse, the size of a statement parameter
  that holds 500 rows, and the `UC-17` fields and report in an Ardoq tenant.
  Whether the default retention meets the period a firm is held to is for its
  compliance function. Each is listed in Runbook 31.

## Note, 2026-12-07

A convergence review of the implementation changed six behaviours before
release; none changes the decision above.

- **A move is recorded once.** A move's ID is a digest of the application, the
  kind, where from and where to, and the batch it was told from. A batch that
  failed after writing its moves but before its placement used to leave the
  next batch to compare with the same earlier placement and write the move
  again, freezing the first row at a soak of 0.0 hours. The next batch now
  finds the move recorded and counts no move of its own.
- **A staged failover keeps its soak.** A later move to the same destination at
  the same level leaves the earlier move's soak running; a move to another
  destination, or at a higher level, still freezes it.
- **Retention keeps what the compliance view counts from.** Before a batch is
  compared, rows past `CANONICAL_ROTATION_RETENTION_DAYS` are deleted through
  `MERGE ... WHEN MATCHED THEN DELETE`, except, while the application has a
  placement within the retention, its first placement, newest site rotation
  and newest rotation of any kind. An application with no placement within the
  retention is removed whole and starts a new baseline when it returns.
- **No address is a name.** A site, zone or host name that parses as an IP
  address is dropped by the connectors; a vCenter host so named is named by
  its ID. AWS reads a resource that two regions list once, under the first.
- **ServiceNow's region is its site in survivorship only.** The consistency
  checks of data quality compare the region the record reports, as before.
- **The sync owns the eight fields only with the flag on, and reads one view.**
  While the flag is off the eight rotation fields are removed from the defaults
  the Ardoq clients take, so the sync neither writes nor empties them.
  Terraform grants the sync principal `USE SCHEMA` on Gold and `SELECT` on
  `vw_app_site_rotation_compliance` alone; NFR-SEC-33 is amended to allow
  exactly that. `last_rotation_type` breaks a tie between two site moves at
  one time by kind. The four rotation field names stay reserved in an
  element's `fields` whatever the flag says.
