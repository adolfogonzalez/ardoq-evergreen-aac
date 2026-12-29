# 0065. Keep the architects' Lucidchart designs in an Ardoq workspace of their own and compare them with what runs

- **Status:** Accepted
- **Date:** 2026-12-20

## Context

ADR 0026 added a Lucidchart connector, which catalogues documents, pages and
shapes in Ardoq, and generators that draw the architecture repository as Lucid
Standard Import packages. Ardoq has since published a Lucidchart integration of
its own, and Lucid an import of Ardoq data. Read from their documentation on
2026-12-20, they are three one-way paths:

- Ardoq's integration exports the components and references of a viewpoint to a
  Lucidchart document ("only block diagrams from viewpoints") and links
  Lucidchart documents to components. Each user connects a Lucid account; the
  Lucidchart plan must be Team or Enterprise.
- Ardoq's AI Visual Importer lets an administrator import a picture or a
  Lucidchart diagram into a new scenario, which is reviewed and merged by hand.
- Lucid's Ardoq data integration imports components into a document as data,
  from one credential an administrator creates, on a Lucid Enterprise account.
  Lucid states that the data goes one way and that changes made in Lucid are
  not reflected in Ardoq.

None of them keeps Lucid and Ardoq in step unattended, and none has an API the
sync could drive.

The architects are to draw every design in Lucidchart, in C4, with its
networking and cloud integrations. Ardoq is the record of what runs, kept
current by the sync. A design and the running estate answer different
questions; neither may overwrite the other, and where they disagree somebody
has to be told.

Ardoq could not be reached from where this was built, and no Lucid account was
used. The shapes of Lucid's answers are from its published reference.

## Decision

**The native integration is the operator's, and the sync calls none of it.**
A runbook says how to connect it, how to give Lucid its Ardoq credential and
where the Visual Importer fits: as a one-off path for a diagram drawn before
the conventions below, into a scenario, never automated.

**What overlaps is retired, what does not is kept.**

| Ours | Native equivalent | Outcome |
|---|---|---|
| The connector's unattended, deterministic read of documents | The Visual Importer: by hand, by AI, into a scenario | No overlap; kept |
| The catalogue of documents, pages and shapes | The link from a component to a document | Kept, in the design workspace; the native link is the operator's choice for running components |
| The generated Standard Import packages | The export of a viewpoint; Lucid's import of Ardoq data | Overlap; the diagram command takes `--no-lucid` and the runbook retires the packages at switch-over |
| The dog-tag join, the comparison, the Gold view | None | Kept, and new here |

Behind `feature.lucidchart_design_workspace.enabled`, off by default. The flag
is read once, when the Lucidchart connector is built; the tree stage asks the
connector what it was built to read and never the flag again, and so does the
manager for the fields the Ardoq clients own and the readiness check after the
pushes (ADR 0031) for what it asks of the design product, so the reading of
the designs, the check of their workspace, the comparison, the links, the
fields and the readiness check of one run follow one decision, whatever is
switched while the run starts, extracts or pushes. The designs are the
Lucidchart connector's reading, so the flag is in effect only with
`connector.lucidchart.enabled` on (ADR 0064's pair of flags), and the readiness
check run on its own asks for the design product only then:

- **A workspace of its own.** The designs go to the workspace
  `LUCIDCHART_ARDOQ_WORKSPACE_ID` names. It must be set and must be, in every
  Ardoq environment and after its workspace routes, another workspace than the
  default and than every other source's; otherwise the connector is not built
  and the run stops with a configuration error that names settings, never an
  ID. At the start of each run the tree stage compares it with the workspace of
  every connector of the run, which covers sources declared in files, and
  refuses to push the designs when one shares it (`design.workspace.shared`).
- **Neither side writes to the other.** The Lucidchart tree is pushed only to
  its workspace. ServiceNow's dog-tag links are given the Lucidchart tree as
  pushed and holding nothing: they plan no reference into the design
  workspace and delete those an earlier run left there, to a shape that is
  now a design element, so no running workspace holds a reference into the
  design workspace. Every reference of this decision starts at a design
  element; Ardoq derives a reference's workspace from its source, so it
  belongs to the design workspace.
- **Conventions in custom data.** A shape is a design element when its custom
  data names a `c4_level`. It may name a dog-tag, a `design_kind` (among them
  the network and integration kinds: `network`, `subnet`, `gateway`,
  `firewall`, `load_balancer`, `dns`, `private_link`, `integration`, `api`,
  `queue`, `topic`, `event_stream`), a `technology`, and a `provider` with a
  `resource_id` that binds it to one discovered resource as a deployment node
  of the architecture repository is bound. A line runs from its first endpoint
  to its second and its text describes the relationship. The level is not
  guessed from a shape's class, nor a direction from an arrowhead: Lucid
  documents neither. A value outside the conventions is left out and named in
  `Design_Convention_Issues`; a `resource_id` of 1,000 characters or more, as
  the connector read it and before anything is stripped, is one, so an ID that
  was cut is never taken for a shorter one. A line's text and a `technology`
  are kept as plain text: markup stripped, entities decoded, control and
  bidirectional characters removed. Two fields hold an architect's free text
  and are kept from starting as a spreadsheet formula (`=`, `+`, `-`, `@`):
  `Design_Technology` is given a leading apostrophe when it does, and
  `Design_Relationships` starts with the sync's own word ("to <target>:
  <text>"), so a label inside it is left as written; only the start of a
  cell is read as a formula. Not neutralised: the names of components and of
  differences, which are the shape's own text or begin with it,
  `Design_Finding_Subject` and `Design_Finding_Counterpart`, which repeat a
  key, a name or a resource ID as written, and `Design_Bound_Resource`. Who
  exports those to a spreadsheet applies the export's own protection.
- **One comparison, made in the run.** As each running source's tree is pushed
  (AWS, Azure, Google Cloud, OCI, VMware, Kubernetes, ServiceNow), the run
  keeps the dog-tag keys its records carry and the pairs of keys its
  connections join. Before the Lucidchart tree is copied for the read model
  and pushed, after the running sources, the design elements are compared
  with that: designed and not running, running and not designed, and
  relationships that differ, compared without direction between keys that are
  both designed and carried by a running record. A bound element is judged by the drift engine
  (`sync.posture.drift_postures`), not by a second rule. Each element is given
  its status, and the differences are added to the tree as records, at most
  500 of a kind with the totals beside them. The same difference found twice,
  as from one element drawn on two pages, is one record; the provider of a
  binding is part of what a difference is. A key whose every element is bound
  to a resource that is there is not called not running. When a running source
  the run is set to read was not read, the comparison says so, naming it, and
  nothing is called not running: one whose read failed, whose connector could
  not be built, or which a source filter or an unfinished restore left out of
  the run. A running source whose read the run holds back as one that may be
  partial was read in part: one a deletion breaker holds back in this run,
  the catalogue's or the aligner's, one whose read came back empty when the
  run could not confirm that it holds nothing in Ardoq, and one with a kind it
  could not list of which nothing kept can be used. The comparison names it as
  held back this run, calls nothing not running, and a binding into it that
  finds no resource says `Not observable`. So it is with one whose orphans
  the aligner withheld at an earlier push, a word no run has answered since:
  the comparison names it apart, as withheld at an earlier push and not
  answered, since this run's read may be whole. With orphan deletion off no
  push answers that word, which stands until it is accepted (Runbook 17) or
  deletion is turned back on. A running source that could not list a kind of resource, under
  every root or some (ADR 0060), was read in part: the comparison names the
  kinds not read and calls nothing not running, what the source carried
  forward of those kinds from an earlier read and any record kept of a
  component found gone are not taken as running, and a binding into that
  source that finds no resource says `Not observable`. A comparison that fails is logged and audited
  (`design.comparison.failure`); the designs are pushed as read, with one
  record that says `Comparison failed` and no difference.
- **The comparison's records have an owner of their own.** The record of the
  comparison and the differences under it are owned by "Lucidchart design
  consistency", not by Lucidchart, as a cloud's security findings have their
  own owner (ADR 0048). The run works them out itself, so the tree it pushes
  holds all there is of them, whatever the read of Lucidchart held. Once a
  design tree is pushed, every component of that owner the tree lacks is
  deleted in that run, with no grace period: whether or not orphan deletion
  is on, whether or not orphan marks are kept, and when the aligner's breaker
  withholds the designs' own orphans. They are never among the components the
  breaker counts, so they neither hide designs that went missing nor trip it
  when many close at once. In detail:
  - A read of the designs that a breaker holds back may be partial: the
    catalogue's breaker in this run, or the aligner's, which withheld the
    designs' orphans at their last push and has not been answered since. It
    is treated as a running source that was not read is. The comparison says
    `Compared in part`, its summary says the read of the designs was held
    back, and nothing is listed as running and not designed, nor a
    relationship as running and not designed: the design may only not have
    been read. What the elements that were read prove is still listed: a
    designed key no running record carries, a binding that does not resolve,
    a designed relationship no running connection joins. The records replace
    the last run's, so nothing stale remains. Bronze and the Gold views keep
    the last whole batch. The run in which the aligner's breaker first trips
    has compared before its push and is not yet known to be held back; the
    next run is.
  - A read that returns no design, with the flag on, pushes nothing and
    writes no record; the records of the last run and their root are deleted
    in that run, so nothing in Ardoq says the designs were compared. The
    designs themselves are orphans under the breaker and the grace period.
    If the catalogue breaker held that read back, nothing is touched.
  - A tree that is refused for a shared workspace, or was not read, is not
    pushed and nothing of the design workspace is touched.
  - A push Ardoq refuses deletes nothing; a delete that fails is logged and
    tried again by the next run.
  - With `feature.model_aligner.enabled` off the tree is pushed and nothing
    is deleted, of the records as of anything else.
  - With the design flag off the records are no longer written and go with
    the tree's orphans after the grace period, when orphan deletion is on.
- **Links to what runs.** A design element is linked to the ServiceNow
  application or product that alone owns its key and to the resource it is
  bound to, through the cross-workspace link reconciler, with the reference
  type in `LUCIDCHART_DESIGN_REFERENCE_TYPE`. A binding to a resource the
  run's tree lacks links nothing and is a difference the comparison lists; it
  is not an unresolved link, which would keep every other design's stale
  links in place until one shape was corrected.
  A running source that could not list a kind (ADR 0060) says nothing of
  what is gone, so a read that failed removes no link: a reference to a
  component of that kind, wherever the source left it unread or the
  component cannot be placed, is kept as it was and its description says
  since when its kind was not read. A read that held something its source
  named no type for may lack a component of any kind, whatever the last
  Bronze copy of the tree held, so every reference into that source is kept,
  as its threat links are, and says since when such reads began. Only a
  component known to have stood under a root that listed the kind whole may
  lose its references. Nothing
  is linked to what the source carried forward of the kind, or kept of a
  component found gone. The reference goes, as any other, once a read that
  lists the kind whole no longer finds the component, and loses the line
  when a run links it again.
- **Two Gold views.** `vw_design_consistency_current` selects the differences
  of the newest Lucidchart batch from the cleansed table.
  `vw_design_comparison_current` selects the record of the comparison from
  the same batch: one row with its status, its summary, the number of elements
  compared and the total of each kind of difference, listed or not. A reader
  takes agreement from that row and never from an empty view of differences:
  no row means no comparison was made in the batch, and `Comparison failed`
  that none could be. A read that returns no design, or one that was held
  back, stages no batch, so the views keep the last whole read and the row's
  batch says which read it is of.
- **In Ardoq.** The product `design`: thirteen `Design_*` fields, the
  component types "Design Consistency" and "Design Finding", the six C4
  level types, which the `lucidchart` workspace is asked for only while the
  product is on (other workspaces name the same types), the reports
  "Design and Running Differences" and "Design Elements and What Runs", the
  use case UC-26, the viewpoint "Design to Running" and the reference type
  `designRunningLink`. The viewpoint follows a design from its systems through
  its containers, components and code to what its links reach: the
  application and the product of the CMDB, and a resource in every type a
  cloud or VMware tree is pushed as, the network model's types included while
  that product is on (ADR 0060).
- **Masked in DEV and QA (ADR 0061).** `masking/classification.json` names
  every field and view column of the feature. The bound resource is a cloud
  resource ID that can carry an account or subscription, so it is masked
  whole, as a component name is. What the architects wrote and what the
  comparison found (the technology, the relationships, the subject, the
  counterpart and the detail of a difference, and the comparison's summary)
  is free text: it keeps its words, and an address or an identifier written
  into it is replaced. The kinds, providers, statuses, counts and the record
  ID of the comparison are a fixed vocabulary or numbers and stay as they
  are. A design element's name is the shape's text, and a Lucidchart
  component's name is free text, as before. A shape owner's mail address is
  the mapper's `Survey_Owner_Email`, masked as a mail address. Masking finds
  an address, an identifier or a name only whole, so no text of the feature
  is cut inside one (`utils/bounded_lists.py`): a `technology` longer than
  250 characters, or one the connector may have cut, is left out and named in
  `Design_Convention_Issues`; a line's text is cut between two words at 250
  characters; `Design_Relationships` keeps as many whole entries as fit in
  1,024 characters and ends with `... and N more`; a difference names at most
  three design elements, each whole, with the count of the rest, and its
  subject and counterpart whole; a difference's name, its kind and subject,
  is cut between two words at 250 characters, or is the kind alone. The
  names the comparison copies are the connector's, which cuts a shape's text,
  a page's and a document's title, a tag and custom data between two words as
  well; the components an earlier release named by a cut inside a word are
  renamed in place once, whatever the flags (ADR 0026, the note of
  2026-12-22).

**A kit of ready-made shapes.** The diagram command writes, with
`--design-kit`, a Lucid Standard Import package of one shape for each C4 level
and each kind, the networking and the cloud integration kinds on pages of their
own. Each shape carries the fields above: the level and the kind set, the
dog-tag, the technology and the binding empty. It is generated from one data
file, checked in under `examples/lucid-design-kit` and held current by
`--check` in CI, and a test reads every shape through the connector. Lucid
imports such a package as a document; its documentation offers no import of a
shape library, which is made in the editor from shapes on the canvas or
published as an extension through Lucid's marketplace. The kit is therefore a
document to copy from, and a team may save its shapes to a library of its own.
Each page of the kit carries a marker in the page's own custom data, which no
shape takes with it when copied; the connector leaves a document with a marked
page out of its read and says so, so the kit shared with the integration user
by mistake is never taken for a design. The marker counts only with the value
the generator writes, surrounding spaces aside.

**Who is trusted.** Whoever can edit a Lucidchart document that is shared with
the integration user can write any dog-tag key and any binding on a shape; the
sync checks the form of a key and the provider of a binding, never who owns
the application or the resource. Sharing a document with the integration user
is therefore the control, and it is the operator's. What a claim that is not
true can do is bounded by the separation above:

- It writes nothing to a running workspace, to a running record or to the
  canonical model of the estate.
- In the design workspace and the two Gold views it can make statements that
  are false: a design element that says `Running` for another team's key, a
  missing "Running, not designed" for that key, a relationship difference
  between keys the author does not own.
- It gives the application, product or resource one incoming reference from
  the design workspace, which Ardoq shows on the target.
- A page that carries the kit's marker with its value leaves its whole
  document out; the run logs the document and the comparison's summary counts
  it, and its elements then leave the workspace as orphans do.

Each design element sits under the page and the document it is drawn on, so a
false claim is traced to its document, whose editors Lucid knows.

No request, credential or dependency is added. Of a diagram the sync keeps
bounded metadata only, as before.

## Consequences

- With the flag off nothing changes: the tree, the order of the pushes, the
  links, the sync's defaults and the readiness requirements are what they were.
- The differences are records of the Lucidchart tree with an owner of their
  own. They come and go with the estate in the run that finds them and never
  count toward a deletion breaker; a first run against an estate that is not
  yet designed lists up to 500 keys as running and not designed.
- A read of the designs that returns nothing leaves no record of a comparison
  in Ardoq; the Gold views keep the row of the last whole batch.
- With the flag on, a shape is no longer linked from ServiceNow's side, and
  the references ServiceNow's side held to shapes are deleted in the first run
  that pushes both trees; the design link replaces them from the other end.
- An architect who does not follow the conventions gets shapes that are
  catalogued and not compared, and a field that says why.
- The diagram command runs offline and reads no flag, so the packages are
  retired by an option the operator adds, and the builder and the checked-in
  packages stay until then.
- Consistency is reported, not enforced. Nothing is written to Lucid, and
  nothing in a running workspace is changed by a design.

## Unverified

Everything against a live Ardoq tenant, and the connector with the flag on
against a live Lucid account. The kit was not imported into one: that Lucid
accepts a custom data field with an empty value, and that a copied shape
keeps its fields, is not confirmed. Lucid's reference of Get Document Contents
(`https://developer.lucid.co/reference/getdocumentcontent`) documents a page's
`customData` as pairs of `name` and `value`, which is what the connector
reads; its Standard Import documents a page's `customData` as pairs of `key`
and `value`, which is what the kit writes. That an imported `key` is returned
as the `name` is not stated by either and is not confirmed. If it is not, the
kit's marker does not come back, and a kit shared with the integration user
is read as design elements without a dog-tag: catalogued, listed with `No
dog-tag or binding`, compared with nothing. Not sharing the kit with that
user avoids it either way. Whether Ardoq
reads a workspace ID without regard to case is not known; two IDs that differ
in case alone are taken for one workspace, which is the safe reading. Whether the Visual Importer still needs the
Scenarios add-on, and whether Ardoq still calls it a beta: its current article
says neither, its integration page still says beta.

## Alternatives considered

- **Drive the native integration from the sync.** It has no documented API,
  is connected per user and its import is an AI feature a person reviews.
- **Let the Visual Importer bring designs in on a schedule.** It imports into
  a new scenario only, by hand, and what it recognises is not reproducible.
- **A second workspace setting for the designs.** Two settings could disagree;
  the Lucidchart workspace is the design workspace.
- **Compare in SQL in the Gold layer only.** Ardoq would then have to be given
  the result by a second path, and the two could differ. The run compares once
  and both are given the records.
- **Ship the kit as a Lucid shape library.** Lucid documents one that
  installs for an account only as an extension published through its
  marketplace; that is a product to build and have approved for the same
  shapes a document gives.
- **Guess the C4 level from Lucid's C4 shape library.** Its class names are
  not published, and a guess that is wrong files a design under the wrong
  type without saying so.

## Note, 2026-12-27: the kit was imported into a Lucid account

The kit was imported, read with Get Document Contents and moved to the trash.
Its 25 shapes and the marker of its three pages came back with the custom data
they were sent with, 104 empty values among them, each pair as `key` and
`value`. This settles what "imported" and "marker" are said above not to be
confirmed about. The connector did not read `key` until that day (ADR 0026), so
a kit shared with the integration user would have been read as a drawing. Two
fields typed by hand in the editor came back in the same form; typed with no
shape selected, they were the page's and marked no shape. Still not confirmed:
a shape copied in the editor, and everything against an Ardoq tenant.

## Note, 2026-12-28: with the aligner off

With `feature.model_aligner.enabled` off the records of the comparison are still
written and none is deleted, as decided above. The tree is now pushed through the
aligner all the same, so a component an architect drew under the name of a design
element is not taken over (ADR 0088).
