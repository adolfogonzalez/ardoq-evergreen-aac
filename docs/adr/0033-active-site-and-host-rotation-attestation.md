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

## Second note, 2026-12-07

A second convergence review changed what the ledger counts as a move and how a
soak ends; the rest of the decision above stands. This note supersedes the
decision above and the first note where they differ.

- **The reach of the sources is not a move.** Each placement row now holds the
  sources and sites that gave a state, active or not, for the application's
  workloads (`stated_sites`). A site no source of those workloads reported on
  in the earlier batch is not a move to it, and one none reports on now is not
  a move from it, unless one of its workloads was active in both. A connector
  switched on, a region added, a source that failed for a batch, or the flag
  turned off and on, records nothing. Below the sites only sites active in both
  batches are compared.
- **A staged failover is one rotation.** A move to the destination of a
  rotation still soaking at its level, as the drain after the destination took
  over, completes that rotation and adds no row; a switchover and its failback
  are two rows however they are staged.
- **A soak ends only on evidence.** A batch in which the application runs
  nowhere, or no source reports on the destination's site, leaves the soak as
  it is. A superseded soak whose destination is still active is confirmed by
  the batch before it is frozen. Every move a batch finds counts for the soaks,
  recorded before or not, so a retried batch freezes what it froze the first
  time.
- **Placement first.** A batch's placement is appended before its envelopes
  and rows, and the next batch first finishes the newest earlier batch the
  reconciliation log does not hold, so a failure part way loses no failback.
- **Retention keeps the soaks the view reads.** Beyond the rows the first note
  names, each site rotation whose soak is longer than that of every later one
  is kept, so the compliance status is the same after the retention as before,
  whatever the retention and the interval.
- **Buckets only.** AWS reads once only a bucket two regions list; any other
  type is named within its region, so two same-named resources in two regions
  are two resources.
- **One flag value a run.** A sync run reads the flag once
  (`PinnedRotationFlag`), so its connectors, the fields it owns and the posture
  step agree. A declared `rotation` block reaches the tree only with the flag
  on. A vCenter host named by an address is named by its ID in
  `esxi_host_name` too, and a long unit is cut before it is composed so it ends
  with the host ID.
- **Evidence where the canonical job writes it.** The read model lists the
  canonical stage as well as the sync's volume, and marks a `site_rotation` or
  `canonical_data_quality` envelope signed only when the canonical key verifies
  it.
- **An eighth module.** What changes a ledger row once written (the soaks, the
  re-pointing and the retention) is `canonical/site_rotation_upkeep.py`.

Consequences this review adds:

- Compute that runs while it stands by, behind a router that sends it nothing,
  is active: a warm-standby switchover by routing alone is not seen. Only
  power, run and replication state are read.
- An application deleted at its origin and rebuilt at a site its sources never
  reported on records no rotation.
- A source that newly reaches more of a site an application serves from, as a
  subscription added in its region, can show a new zone as a zone rotation.
- The placement views list active sites only, so they do not show that a
  backup site exists; alternate storage is not tracked.
- Write-once rests on the writer's exclusive create; the read-only mode is
  best effort on a Unity Catalog volume, the sync identity can write to the
  volume that holds the envelopes, and no retention lock is provisioned. The
  soak of an open rotation is updated unsigned; its final figures are signed
  in the envelope of the batch that freezes it.
- Not verified against a live system, beyond the list above: the identifier
  Cloud Control gives each type and whether a bucket is listed by every region,
  a `ROWS` window frame and `collect_set` on a Databricks SQL warehouse, and
  the volume layout and grants of a deployment whose canonical stage is its
  own volume. Each is listed in Runbook 31.

## Third note, 2026-12-07

A third convergence review closed false moves the second left open and two
ways a batch could be lost; the rest of the decision stands. This note
supersedes the decision above and the two notes before it where they differ.

- **A state the sources could not read is no move.** A workload whose state is
  `UNKNOWN`, as a database read during its backup or a machine read while it
  starts, keeps the place it had while the application's last earlier batch
  held it active. The placement row says so in a new column, `active_state`.
  Such a workload gives no site a state, and a destination it alone keeps
  active neither confirms nor freezes a soak.
- **Only zones are zones.** An availability zone of Azure, AWS, GCP or OCI and a
  VMware cluster are zones; a machine of Ansible or IBM ACE and a CMDB item's
  rack are not, so such a machine added or replaced at a site where the
  application runs is no move.
- **A drain stays with the sites that remain.** A site no source reached is a
  destination only when every earlier site was left, so a drain in the batch a
  region is first reported goes to the site that remains. A drain moves the
  application to every site that remains, so it freezes no soak whose
  destination is still active, however many sites a failover went to.
- **A staged failover is the drain in the next batch.** Only the drain found by
  the batch right after the one that recorded a move from the drained site,
  while that move's destination is still active, completes it. A later drain is
  a move of its own, so each isolation exercise of an active-active
  application is two rows. Which drain completes a move is told from the
  rotations the compared batch recorded, so a batch finished again after a
  later one, or retried part way through its rows, reads the same.
- **Placement before anything.** A batch's placement is appended before the
  upkeep, and every earlier batch placed since the last one the reconciliation
  log holds is finished, oldest first. Only a batch whose very first write
  failed, and that a later batch overtook, is lost.
- **Retention keeps what is still soaking.** A rotation whose soak may still
  grow is never removed while its application is placed within the retention,
  and that is judged on the placement before the batch, so a returning
  application still starts a new baseline.
- **Twenty names.** The compliance view names the first 20 sites and hosts,
  sorted, and the posture step takes the lists whole, as a site's name may
  hold a comma.
- **The stage is listed, not made.** The read model lists the canonical stage
  only when it is a directory the sync can open, and never creates it, so a
  deployment whose sync cannot reach the stage publishes its own evidence as
  before.
- **A rotation envelope read keeps to its category.** For a caller without
  `intel.read` the evidence read by ID asks the warehouse for `site_rotation`
  envelopes only, so no other envelope is fetched for it.

Consequences this review adds:

- An application active-active across two sites whose isolation exercise
  drains a site in the batch right after the restoration of the other reads
  as the end of that restoration, not as a new exercise: two consecutive runs
  cannot tell the two apart.
- A rotation table gains no row from a scale-out at a datacenter, and a host
  rotation is only a VMware host's.
- Not verified against a live system, beyond the lists above: the words each
  provider returns for a transitional state, which decide how often a workload
  keeps its place as `UNKNOWN`; `slice` and a `ROWS` frame on a Databricks SQL
  warehouse; and `os.path.isdir` over a Unity Catalog volume the sync may not
  read.

## Fourth note, 2026-12-07

A fourth convergence review found that a reading the sources could not trust
could still move a workload, and that two sentences above claim more than the
ledger does. This note supersedes the decision and the three notes before it
where they differ.

- **An unreadable workload stays where it was.** A workload whose state is
  `UNKNOWN` is placed at the source, site, zone and host of the row that held
  it `ACTIVE` in the application's last earlier batch, not where the
  unreadable reading puts it, and only for that batch: a second batch in a row
  that reads it `UNKNOWN` places it nowhere, so an application whose
  workloads stay unreadable has no placement row in that batch. A move it made while
  unreadable is told by the batch that next finds it active.
- **A merge is no move.** Each placement row keeps the entity it was written
  for, `original_workload_enterprise_entity_id`, which a merge never re-points.
  A workload of which a merge re-pointed a row in either batch neither counts
  as active in both nor makes a site, zone or host left or reached through a
  source's state, so two entities placed at different sites that turn out to
  be one workload record nothing, whichever survives.
- **A zone is the unit's source's.** The zone and the host follow the source of
  `hosting_unit`, not the source of the state, so a CMDB rack on a cloud
  workload that has no zone of its own is no zone.
- **A drain at any level keeps what is still active.** A drain of a site
  supersedes no zone or host soak whose destination is still active, as a
  drain of its own level already did not.
- **The soak is not a lower bound.** A run in which the application ran nowhere
  neither confirms nor ends a soak, so a soak can span such a run and is
  confirmed again once the application is back at its destination. The
  sentence "The soak is a lower bound" in the consequences above is withdrawn;
  `soak_batch_count` and the placement ledger show the runs a soak spans.
- **A host scale-out is a host rotation.** A VMware machine added on another
  host of an application's cluster changes the set of active hosts, which
  the ledger records as an `ESXI_HOST_ROTATION`. The third note's "A rotation table
  gains no row from a scale-out at a datacenter" holds for sites and zones
  only.
- **Each evidence volume from its own newest.** The read model lists the
  canonical stage from the newest envelope published of the canonical job's
  categories and the sync's volume from the newest of every other, so a stage
  that could not be listed for a while is read again from where it stopped.

Consequences this review adds:

- An envelope a failed attempt signed stays on the volume; the envelope a row
  names is the one that records it, and `v_evidence_site_rotations` may list
  a rotation under both.
- A cloud workload read `UNKNOWN` outranks a CMDB item read `ACTIVE` for the
  same merged entity, so such a workload is not placed until a source reads
  it again.
- An IBM ACE integration server's site is its endpoint's host, so a changed
  endpoint URL reads as a `DATACENTER_SWITCHOVER`.
- While a stage after the rotation stage keeps failing, the batches it leaves
  unlogged are finished again by every run, so the statements a run sends
  grow with them until the stage succeeds.
- The `gold_reconciliation.py` edits are the ledger hook and the row hash
  that leaves the placement attributes out of `dim_entity` versions.

## Fifth note, 2026-12-07

A fifth convergence review found that the merge rule of the fourth note
missed the commoner way a workload changes who reads it, and that a workload
read `UNKNOWN` could still take the place of another entity's row. This note
supersedes the decision and the four notes before it where they differ.

- **A change of source is no move.** A workload counts as active in both
  batches only as the same source read it, and one the other batch holds as
  another source read it makes no site, zone or host left or reached through
  a source's state. A CMDB item bound to its cloud instance, vCenter
  connected, or vCenter no longer listing a machine whose CMDB item still
  reads it active changes the source and records nothing. This replaces the
  fourth note's merge rule: a merge of entities placed at different sites
  records nothing because it changes the source, and a move the same source
  reads in the batch of a merge is recorded.
- **An unreadable workload keeps its own row's place only.** The batch before
  must be the newest the ledger holds, and the workload must have had one row
  there, written for the entity it is now: one with a row a merge re-pointed,
  or whose row names an entity a merge has since retired, keeps no place.
- **One move, one row.** A batch finished again after a merge or a change of
  source gave one of its moves another other end records nothing new: a drain
  is known by the member it left and any other move by the member it reached.
- **A site a cloud source places is a region**, whatever other source places
  it too and whatever order the rows come in, so the kind and the rotation ID
  do not depend on that order.
- **Only the newest batch keeps the ledgers.** A batch reconciled again after
  a later one re-points and removes nothing: the retention as of its time
  would remove rows the later batches count from.

Consequences this review adds:

- A move that a source other than the one before reads, in the batch of the
  change, is not recorded; the next move the same source reads is.
- A site renamed in its source, as a ServiceNow location, a vCenter
  datacenter or an Ansible `site` variable, reads as a
  `DATACENTER_SWITCHOVER`, as a changed IBM ACE endpoint does.
- With `CANONICAL_SURVIVORSHIP_REGISTRY` ranking the sources of
  `hosting_site` apart from those of `active_state`, a change of the site's
  source alone is not seen as a change of source.
- The ledger knows a batch by its placement rows only, so a run that placed
  no application at all does not keep a workload of unknown state from
  keeping its place across it.
- The fourth note's consequence that a cloud workload read `UNKNOWN` on a
  merged entity "is not placed until a source reads it again" is withdrawn:
  like any workload it keeps its own row's place for one batch, unless a
  merge joined another entity's row to it there.

## Sixth note, 2026-12-08

A sixth convergence review found that a change of source could still make a
site look reached, and corrected a reason this record gave. This note
supersedes the decision and the five notes before it where they differ.

- **A site is reached only through a workload that was not there by another
  name.** A site no source reached before is a destination only when every
  earlier site was seen to be left, and only through a workload the earlier
  batch held as no other source read it. vCenter connected, or no longer
  listing a machine, in the batch another workload of the application moves,
  records only that workload's move, at the site and the zone level alike.
- **A workload of unknown state keeps a place only where it had one row.** A
  row of any state that a merge joined to it in the batch before, an `UNKNOWN`
  one held there included, means it keeps none.
- **One level a batch.** A batch finished again after a merge that makes its
  move look like one at another level writes nothing more: the move it
  recorded stands, and its soaks follow that move.
- **A site a cloud source places is a region in the compliance view too.**
  `active_site_kind` is `REGION` when every active site is one, `DATACENTER`
  when none is and `MIXED` otherwise; before, a site the CMDB also placed read
  as `MIXED`.
- **`last_confirmed_at` starts at the run that observed the move,** whatever
  the state of the workloads at its destination, and later runs move it only
  while a workload of known state keeps the destination active.
- **Correction.** The consequences of the decision say the first canonical run
  on this version opens one new version of each `dim_entity` row "because the
  provenance part of the row hash now leaves the placement attributes out".
  The new version opens because the row hash now covers the two declared
  rotation attributes, as columns and as provenance entries; leaving the
  placement attributes out is what keeps them from opening further versions.

Consequences this review adds:

- A failover to a site no source reached before, in a batch in which another
  site's workloads changed source or left unseen, is not recorded; the next
  move the sources see is.
- The sync process holds the canonical key as well as the sync's own, to
  verify what it publishes, and an HMAC does not tell the signer from the
  verifier: the identity that can write the evidence volume can also write a
  `site_rotation` envelope the read model calls signed. The control mapping
  says so for AU-9.

## Seventh note, 2026-12-08

A seventh convergence review found that a batch finished again after a merge
could still write a move it had not recorded, that a workload deleted at its
source went on confirming a soak, and that two claims of the notes before
were wider than the code. This note supersedes the decision and the six
notes before it where they differ.

- **An application's moves in a batch are written together, once.** They go
  in one envelope and one statement, so an application the batch recorded a
  move for has them all. A batch finished again writes it no other row,
  whatever a merge or a change of source since makes of its placement:
  another other end, another level, a drain from a site the move never
  named, or no move at all. The move it recorded stands, and the soaks that
  move ended are frozen as it ended them. This replaces the fifth note's
  matching of a drain by the member it left and of any other move by the
  member it reached, which missed a drain from a second site that left. An
  application with more than 500 moves in one batch has an envelope and a
  statement of its own, larger than the others.
- **A workload its source lists no more is not read.** An entity none of whose
  records the source of its state listed, in a later batch of records that
  source logged, is read as `UNKNOWN`: it keeps its place for one batch, as
  any workload of unknown state does, gives no site a state and confirms no
  soak. Before, its entity stayed `ACTIVE` at its last site until it went
  stale after 7 days, and each run in that time confirmed the soak of a
  rotation to that site. A source that failed or was not synced logged no
  batch, so its entities keep their state, as the decision says.
- **Correction to the fourth note.** It says a move a workload made while
  unreadable "is told by the batch that next finds it active". That holds
  when the batch before that one held the workload, or held the application
  nowhere. When that batch held the application elsewhere only, the site the
  workload comes back at is a destination as any site newly reached is, and
  a site no source gave a state at is not one.
- **One level a batch, not one kind.** At the site level each row's kind is
  that of its destination, so one batch can record a `REGION_FAILOVER` and a
  `DATACENTER_SWITCHOVER` for an application.

Consequences this review adds:

- The soak of a rotation whose only workload at the destination was deleted
  at its source stays open at its last figure: no source sees the
  destination inactive, so nothing freezes it. The compliance view reads the
  figure it has.
- A workload a source lists no more for one run, and lists again, is of
  unknown state for that run and confirms no soak in it.
- Task 5 reads the batch log of the cleansed schema and the crosswalk, which
  it did not before: the state's own source is the one that must have listed
  the entity, whatever another source of it lists.
- A drain to a site that only a workload of unknown state keeps is still
  recorded, to that site.

## Eighth note, 2026-12-08

Two further convergence reviews found that the seventh note's rule for a
workload its source lists no more held only for an entity one source reads.
This note supersedes the decision and the seven notes before it where they
differ.

- **Listed no more is told by the state's own source.** The seventh note's
  rule compares the latest batch of records the source of the state logged
  with the newest batch that held a record of the entity from that source,
  read from the crosswalk, not with the entity's newest record. An entity
  survivorship quarantines is still listed, and one another source still
  lists is not read through that source.
- **A workload no source gives a state for is of unknown state.** When the
  source that gave its state lists it no more and a record of another source
  keeps the entity without one, it keeps its place for one batch, as any
  workload of unknown state does. Before, it was placed nowhere at once.
- **A workload a source reads active and none gives a site for stays where
  it was.** When the source that gave its site lists it no more and a CMDB
  item without a location still reads it active, it keeps the site, zone and
  host of its own row in the batch before, under the source of that row,
  for as long as that lasts: under the name of the source that reads it now,
  its return at another site would be a change of source, and a location
  that source is given later would be a move. Before, it left placement at once, and
  a sibling whose source still gave a state at the site made that a signed
  move no workload made.
- **A rotation counts the workloads read active at its destination.**
  `active_workload_count` leaves out a workload kept there while its state
  was unknown.

Consequences this review adds:

- A workload kept at its last site because a CMDB item reads it active and
  gives no location confirms a soak there, on the CMDB's word, until a
  source gives it a site or a state other than active. If it moved
  meanwhile, the move is told when the source of its row next lists it;
  a location the CMDB item is given instead reads as a change of source,
  so a move the CMDB alone reports that way is not recorded.
- Where the canonical evidence key and an evidence store are set, Task 5
  runs the ledger's statements on every run whatever the flag says, before
  the Gold views and the reconciliation log.

## Ninth note, 2026-12-15

The cloud sources were run against live accounts. Of what the notes above
list as not verified against a live system:

- Azure Resource Graph returns `properties.extended.instanceView.powerState.code`
  for a virtual machine: a running one reads as active and a deallocated one as
  stopped, with its zone. Database services were not run.
- AWS Cloud Control `ListResources` returns the state, the zone and the tags of
  an EC2 instance and an RDS instance. For a bucket it returns the name alone,
  and for a function and a Bedrock guardrail it leaves out the tags, so those
  types carried no dog-tag and no stack. The source now reads each of them by
  identifier (`src/ardoq_sync/connectors/aws.py`). The identifier Cloud Control
  gives is the instance ID, the bucket name, the database identifier, the
  function name and, for a guardrail, its ARN. The account allowed one region,
  so whether a bucket is listed by every region stays unverified.
- Cloud Asset search returns `state` for a Compute Engine instance, and the
  instance's zone. It refused the read mask as the source sent it: the paths
  were the JSON API's camel-case names, and over gRPC the mask takes the
  protocol buffer's (`asset_type`, `display_name`, `versioned_resources`). Every
  read of a real project failed until that was corrected
  (`src/ardoq_sync/connectors/gcp.py`). Cloud SQL was not run.
- OCI Resource Search was run over a bucket, a virtual cloud network and its
  resources, and the tenancy's users, groups, policies and tag definitions:
  16 results. Half read as active and half with no state, and none named an
  availability domain, so none has a zone. The source could not be built at
  all before the run: its call of the SDK's signer and its client
  configuration were corrected (`src/ardoq_sync/connectors/oci.py`). A compute
  instance was not run.
- The ledger's tables, the three views and the metric view were created by the
  canonical job on a Databricks SQL warehouse.

Still not verified: an OCI compute instance, vCenter, IBM ACE, a ServiceNow instance, an Ardoq
tenant, the words a provider returns for a transitional state, and a
deployment whose canonical stage is a volume of its own.

## Tenth note, 2026-12-15

A second set of live runs covered what the ninth note left open, and changed
two readings:

- AWS Cloud Control `ListResources` returns an RDS read replica with none of
  the properties that name its source, so the replica read as active. The
  source instance lists its replicas under `ReadReplicaDBInstanceIdentifiers`;
  an instance another one of the region names there, by identifier or ARN, is
  now a standby (`src/ardoq_sync/connectors/active_placement.py`,
  `src/ardoq_sync/connectors/aws.py`). A replica whose source is in another
  region is listed by no instance of its own region and still reads as active.
- Azure SQL returns `availabilityZone: NoPreference` for a database in no
  chosen zone, which was taken as a zone named "NoPreference". It is now no
  zone. A primary database read as active and its geo-replica as standby; a
  Function App read as active.
- A Cloud SQL instance read as active with its zone, and its read replica as
  standby.
- An OCI compute instance read as active, and as stopped once stopped, with
  its availability domain as the zone. Resource Search returns it only to a
  group that may `read instances`; `inspect all-resources` is not enough. An
  Autonomous Database read with no state while provisioning and as active once
  available. No result held additional details, so no fault domain is read.
- The canonical job wrote `fact_app_active_placement` from what the four cloud
  sources and ServiceNow read, and `vw_app_site_rotation_compliance` gave each
  application `NEVER_ROTATED`. No rotation was recorded, as no workload changed
  site between the runs.

Still not verified: a recorded rotation over live records, an AWS replica in
another region, vCenter, IBM ACE, an Ardoq tenant, the words a provider returns
for a transitional state, and a deployment whose canonical stage is a volume
of its own.

## Eleventh note, 2026-12-18

The ACE source was run against an integration node of IBM App Connect
Enterprise for Developers 12.0.4.0 with three integration servers, one of them
stopped, and one stopped application and message flow.

- A listing gives a child's state only when asked two levels deep (`depth=2`),
  in the `state` of its `active` block: `started` or `stopped`. The node
  returned no `runState`, which the source read until now, so every state had
  read as unknown. The source now reads `active.state`.
- A started server, application and flow read as active and a stopped one as
  stopped, each with its integration server as hosting unit.
- A stopped server answers 503 for its children; the source no longer asks it.

Still not verified for IBM ACE: a state other than `started` and `stopped`,
ACE 11, and a standalone integration server.

## Note, 2026-12-26: how a site and a unit are cut

A site and a unit hold at most 256 characters. ADR 0068 (its note of
2026-12-26) cuts a longer unit between two words where the unit is a name
alone: that of IBM ACE, Ansible, Kubernetes and ServiceNow, from which the
ledgers read no zone and no host. The site of every source and the unit of
the four clouds and of VMware are cut at the limit wherever it falls, as
they always were. The ledgers tell a move by comparing those texts between
two runs and make the IDs of their rows of them, so they are never cut
otherwise: a place under another text would be a move no workload made.

## Note, 2026-12-27: which end of a rack relationship is the rack

The words of the relationship types were read from a ServiceNow developer
instance. The parent of `In Rack::Rack contains` is the item and the child the
rack, and the source read it as the item containing the rack. It now reads the
rack as containing the item. The other types on that instance lead from the
parent, as they were read; `Rack::Racked in` is not on it and is read as its
words say. In Ardoq the reference the wrong way round stays beside the right
one until somebody deletes it: no run removes a reference of that type.

A rack that carries an application key of its own now passes it down to what
is in it, as any container does, where a rack took the key of a server.

## Note, 2026-12-28: one flag value a run, for three flags

The class that reads the site rotation flag once a run is now `PinnedFlags`, in
`src/ardoq_sync/sync/run_switches.py`. It reads the two switches of the model aligner
once as well (ADR 0088).
