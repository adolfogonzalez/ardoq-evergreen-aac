# 0066. Simplify the pipeline's wiring without changing what it does

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

Each of the last three features changed between 81 and 113 existing files, and
39 files were changed by all three. The platform is to be maintained by
developers who are new to it, and a change of that width cannot be reviewed by
one.

The width has four causes:

- **A feature is named by hand in many lists.** The flag it needs, the fields it
  gates, its product for the readiness check and its product for the bootstrap
  are four lists in four files. What a source is (a cloud, its provider, a
  discovery source) is restated as a tuple or a mapping in more than a dozen
  modules, and two lists of one name hold different sources.
- **The tree stage asks instead of being told.** It finds out what to do for a
  source by checking the connector's class, comparing the source's name and
  reading flags inline, and reads a connector's state with `getattr`, taking a
  missing attribute to mean "everything was read". That default is the unsafe
  one: what was not read is then taken for gone.
- **Two modules stand at the size limit,** so the next feature must split one
  before it can add to it.
- **Imports run both ways.** The API imports the sync for a view's name and so
  loads modules of the engine; the canonical model imports the sync in a dozen
  places.

The same review found smaller things: constants nothing references, sentences
in the guides that are no longer true, and places where `str.isdigit` guarded an
`int` conversion. `isdigit` is true of a superscript two, which `int` refuses,
and `int` refuses a text of several thousand digits, so a number an outside
system wrote could stop a run or, in the MCP transport, fail a request.

## Decision

1. **No behaviour changes.** Nothing pushed to Ardoq, no SQL statement, no API
   or MCP response and no audit event changes. Each step is shown to change
   nothing by comparing what the code produced before and after: the payloads
   the tests build, and a replaced function's answers over the same inputs.
   The one exception is item 2.
2. **A number in outside text is ASCII digits.** `ardoq_sync.utils.numbers`
   holds `is_ascii_digits` and `ascii_int`: one to eighteen of the digits `0`
   to `9`, and None for anything else, never an exception. A third function,
   `ascii_digits_exceed`, says whether digits of any length state more than a
   limit, for a declared size; `is_ascii_number` and `ascii_number` read a
   number with a fraction in every ordinary way to write one (a sign, a point,
   an exponent, space about it) and in no other, where `float` and `Decimal`
   also read `nan`, an infinity, an underscore and the digits of every script;
   `finite_float` holds a number value to what a float holds; and
   `number_of` reads a figure a store answers, as text or as a number of the
   driver, with `required_number` where the run cannot go on without it. One
   function converts with `float` and then judges the form, so what is judged
   a number is what converts, and the space about it is the space `float`
   takes off; a place that always stripped the text first still does. A pattern
   matches a digit as `[0-9]`, and the same ASCII text as it did. Every place
   that asked `isdigit`, `isnumeric` or `isdecimal` of text reads through the
   module, with or without an ASCII check of its own, and a test fails on any
   of the three names anywhere else in `src/` or `scripts/`, and on `\d` in a
   pattern without `re.ASCII`. The bootstrap cannot import the package (ADR
   0013) and keeps a copy of `ascii_int` that a test holds to it. Text that
   was read as a number and is not one to eighteen ASCII digits is now treated
   as text that is no number.
3. **Source traits.** What a source is goes on its description
   (`ardoq_sync.source_descriptors`, ADR 0040): the provider token a manifest
   or a configuration item names its resources by, and its traits. A trait is
   a fact about the source (`cloud`, `runtime`, `cmdb_named`,
   `machine_discovery`, `drawing`, `work`), never the name of a feature. A
   module asks for the sources that have one with `sources_with`, and the
   description is refused when a source of a kind lacks that kind's trait. The
   trait of the kind `cloud` is `runtime`, so a new source of that kind cannot
   be described without the provider a manifest binds its resources by.
   Whether it is a public cloud as well is the `cloud` trait, which no check
   can decide: VMware is of the kind `cloud` and is not one. A test names the
   sources of that kind without the trait, and another fails when a source
   with the trait is absent from a list of clouds still written by hand, so
   neither can happen unnoticed. The two
   lists called `DISCOVERY_SOURCES` hold the same six sources and mean two
   things, so each is built from a trait of its own. A list that is a
   judgement stays written by hand, and a test holds it to described sources:
   the orders of trust, the sources a design is bound to, the sources of data
   stores and of products.
4. **One row for a feature.** A feature behind a flag is one row of
   `ardoq_sync.feature_manifest`: its flag, the flag it needs, its product,
   and the attributes and type registry keys it gates. The flag needs, the
   gated defaults and the products with their flags are built from the rows,
   and `in_effect` stands beside them; ADR 0064 names the place the flag
   needs had before. The rows are in the order the products were always
   listed in. The three lists the rows replace were each in an order of its
   own, and each order is read: the products' by the blueprint and by a
   deployment's parameter file, the other two by a run, which asks the flag
   service for the flags in them and names the first it could not read. The
   gated defaults and the products' flags therefore keep their orders, each
   written once as the flags that are read first (`read_order`). Two places cannot
   load the rows and name the products themselves, each held to the rows by a
   test: the bootstrap, which runs without the package (ADR 0013), and the
   use-case catalogue, which is exported from a checkout without the flag
   client's libraries.
5. **A connector contract.** `SourceConnector`
   (`src/ardoq_sync/connectors/base.py`) declares what the sync reads from a
   connector, and the sync reads it no other way: no `getattr`, `hasattr` or
   `setattr` of a connector remains in `src/ardoq_sync/sync/`.
   - **The tree read.** `fetch_resource_tree()` is on the base and returns
     `None`. A connector has a tree when its class overrides the method, which
     `reads_tree()` answers; the run asks that, where it asked whether the
     method existed. The two are kept apart on purpose: a connector that
     overrides the read and returns `None` has failed its read (the run records
     the source as failed and its components are left alone), it is not a
     source without a tree. The read returns every node of the tree in one
     list, each child naming its parent in `parent_id`; a node holds no
     children.
   - **The read report.** `read_report()` returns one frozen `ReadReport`
     (`src/ardoq_sync/connectors/contract.py`): the kinds the read could not
     see, for the whole source and by root, the cause of each, the count of
     resources without a type, whether its type names fold case, the kinds
     that are optional, the reference types the connector owns, the facets it
     carries and the names its nodes had before a cut. A connector states it
     with `self._state(field=...)`, the one method that assigns the report: it
     replaces the named fields under a lock and keeps the others, so two
     threads that state different fields lose neither. A misspelled field is a
     type error and raises when the line runs; an attribute named like a field
     in a module that defines a connector, and an assignment to the report
     anywhere but in the base, each fail a test. A statement replaces a field
     whole, so readers that work in several threads gather what they could
     not read and state it once. The report of a connector that
     states nothing is the empty one: everything was read. That is what the
     probes took for a missing attribute, and it stays the default so that
     nothing changes; it is the unsafe one, now written in one place.
   - **What one source offers.** Costs, design documents, policy results,
     runtime bindings and unloaded inputs are each a small protocol in the
     same module (`ReadsCosts`, `ReadsDesigns`, `StatesPolicy`, `BindsRuntime`,
     `NamesUnloadedInputs`). The collaborator that wants one asks with
     `isinstance`, and a connector that lacks a member of the protocol is not
     one. The base does not grow a method per source.
   - **Reads behind a flag.** Placement, the capability library, exposure, the
     network model and messaging moved from the base to the abstract classes of
     `src/ardoq_sync/connectors/estate_reads.py`, which the connectors that
     make those reads extend. The base imports the settings and the contract
     and nothing of a feature.
6. **Step registries.** The tree stage runs two ordered lists, `TREE_STEPS` and
   `LINK_STEPS`. A step is a record: its name, its function, the sources it
   runs for and the flag it needs. The order trees are pushed in is data, and
   the alignment of a tree takes one value instead of fifteen parameters.
7. **Imports point one way.** The API and the MCP server import nothing of the
   sync, the connectors or the store; the canonical model imports nothing of
   the sync. A name several of them need lives in a module that imports none
   of them. One test holds the table and has no list of exceptions.
8. **Generated tables.** The flag and source tables of the guides are written
   from the rows and the description, and CI fails on a stale one, as it does
   for `docs/cmdb_data_elements.md` (ADR 0045).
9. **What is left out.** Cuts that leave part of a word, the rename a
   same-named node causes, identifier columns in masked views and the
   retirement of further flags each change behaviour. Each is a decision of
   its own.

Items 1 to 5 are built as this record states them, with the removal of the
dead constants and a faster Ardoq test double. Items 6 to 8 are not built yet;
each is built in a pull request of its own.

## Design patterns the pipeline uses

A developer changing the pipeline should recognise these and extend them
instead of adding a second way.

| Pattern | Where | What it gives |
|---|---|---|
| Descriptor, and lists built from it | `src/ardoq_sync/source_descriptors.py` (ADR 0040); `src/ardoq_sync/feature_manifest.py`; `src/ardoq_sync/cmdb_first/data_elements.json` (ADR 0045) | A source, or a data element, is described once; nothing else lists it by hand |
| Registry | `src/ardoq_sync/default_registries.py`, `src/ardoq_sync/sync/gated_defaults.py`; with this record, the step registries | Behaviour is added by adding a row, not a branch |
| Plugin discovery | `src/ardoq_sync/sync/connector_discovery.py` | A connector module is found by being there; no list of connectors exists |
| Declarative source | `src/ardoq_sync/declared_sources/` (ADR 0041) | A source that is a set of listings is a JSON file, with no code |
| Template method | `SourceConnector` in `src/ardoq_sync/connectors/base.py` | The run takes every connector through the same calls (`create`, `fetch_data`, the tree, `release_run_data`, `close`); a connector fills in what it needs and inherits the rest |
| Strategy | The listing rows of `src/ardoq_sync/connectors/cloud_network_aws.py`; `EntrioDeltaSource` in `src/ardoq_sync/sync/native_delta.py` is a protocol with one implementation today, so it is a seam for a second way and not yet a choice between two | One of several ways to do a step is chosen by data |
| Adapter | Each module of `src/ardoq_sync/connectors/` | A source's own shapes become `ResourceNode`, the one shape the sync knows |
| Facade | `ArdoqMultiClient` in `src/ardoq_sync/sync/multi_client.py` | One call delivers to every Ardoq environment in priority order |
| Decorator | `MaskedEnvironmentClient` in `src/ardoq_sync/sync/masked_client.py` (ADR 0061) | A DEV or QA environment's client is wrapped so what it sends is masked |
| Medallion (Bronze, Silver, Gold) | `src/ardoq_sync/canonical/` | Records are kept as read, then cleansed and matched, then served as views |
| Slowly changing dimension, type 2 | `src/ardoq_sync/canonical/gold_reconciliation.py` | An entity's history is kept as versions, not overwritten |
| Circuit breaker | `src/ardoq_sync/sync/lifecycle.py`, `src/ardoq_sync/sync/aligner.py` | A run that would delete too much holds the deletions back |
| Write-ahead record | `src/ardoq_sync/sync/manager_tree_gaps.py` (ADR 0060) | What a push is about to rely on is saved before the push |
| Generated document with a staleness check | `src/ardoq_sync/cmdb_first/page.py`, `src/ardoq_sync/architecture/diagrams.py` | A page or a diagram is written from data, and CI fails when it is stale |
| Trust boundary held by tests | The engine and the API | The API holds no secret and starts work only by triggering the job |

## Consequences

- The changes of behaviour are these and no others.
  - A digit `int` cannot read, such as a superscript two, no longer fails a
    ServiceNow sign-in (the token's lifetime), an Azure source (a port
    range), a module version's comparison, the posture step (a count held as
    text) or a request to the MCP endpoint (its Content-Length, answered 500;
    such a header now declares nothing and the body is counted as it is
    read).
  - More than 4,300 ASCII digits, which `int` refuses, no longer fail those
    five, nor a Content-Length sent to the MCP endpoint (500, now 413 when the
    number it states is past the bound, and read as the length it states when
    it is not), a `limit` or an `offset` of the API (500, now the 400 a value
    that is no number gets), a response's Content-Length in the bounded
    session (now refused as too large only when the number it states is past
    the bound: a small number behind thousands of zeros, which raised, is
    accepted), the `Retry-After` of an Azure Migrate export, the key of a
    reference type in Ardoq's model, a count of changed rows the warehouse
    answers as text, an environment label `ENV-<n>`, an environment's number
    in the masking state or a reference type answered to the bootstrap's
    wizard.
  - Digits of another script that `int` reads are no longer a number: in the
    token's lifetime, the port range, the version and the count above; in a
    Google service account's unique ID, the depth a type registry key ends
    in, an Entrio version note's code and the digit a region's name ends in;
    in a Content-Length sent to the MCP endpoint; and in the key of a
    reference type in Ardoq's model, which Ardoq writes in ASCII digits.
  - ASCII digits of nineteen characters or more, leading zeros counted, are no
    longer a number: in the lifetime, the port range, the version and the
    count; in a `Retry-After` (a throttled request waits the growing wait and
    an Azure Migrate export the default one; before, the throttled request
    waited the number of seconds stated up to its cap, so a small number
    behind leading zeros was waited as written, zeros alone as no wait and a
    large number as the cap, and the export waited the number stated, held
    between its shortest and its longest wait); in a process name of an Azure
    Migrate export, ordered among the names where it was ordered among the
    ports, which decides what is kept of a pair that names more than its
    bound; in a count of changed rows, then not reported; in `ENV-<n>`, taken
    as a name; in an environment's number in the masking state, left out; in
    the key of a reference type; in a `limit` or an `offset` whose value is in
    range behind leading zeros, answered 400; and in a reference type answered
    to the bootstrap's wizard, kept as a name.
  - A Content-Length of ASCII digits is otherwise judged as before, whatever
    its length: leading zeros count for nothing and more than eighteen digits
    after them is more than any bound.
  - A number with a fraction is read in every ordinary form and in no other.
    Where `float` or `Decimal` read a source's text, every ordinary way to
    write a number is read as before: a plus or a minus sign, digits with a
    point among, before or after them, an exponent, and space about it. Four
    things those two also read are no number: `nan`; an infinity (`inf`,
    `Infinity` and, where `float` read the text, a number too large for one,
    such as `1e400`); an underscore between digits; and the digits of another
    script. Nor is a text of more than 64 characters, the space about it
    aside, which no amount, measure or duration reaches. The places, and what
    each does with such a text: a messaging retention given in seconds or days
    (no retention; `nan` and an infinity gave none before either, through the
    number field's own check); a messaging number field held as text (no
    field, as before for `nan` and an infinity); a FinOps row's coverage
    (rejected as `INVALID_COVERAGE` with `not a number`, where each was read
    as a percentage or, when what it stated was none, as `nan`, an infinity
    and a number past 100 are not, rejected with `not a percentage from 0 to
    100`; `1e400` is rejected with that message, as before); a FinOps amount
    (rejected as `INVALID_AMOUNT` with `is not a number`, where each was read
    or, for `NaN` and `Infinity`, rejected with `is not a finite amount below
    10^15`); a ServiceNow amount (no amount, as before for `NaN` and
    `Infinity`); a number a scorecard rule compares, written as text (no
    number, and the rule is not evaluated for that resource); a cost held as
    text in a masked environment (masked as a name is, as before for `nan` and
    an infinity; every figure in ASCII digits within the bound is still masked
    as a figure); the `Retry-After` the API's acceptance check reads (the
    shortest wait, where it waited the number up to its longest and `nan`
    reached `time.sleep`, which raises); and the number the ServiceNow
    backfill script compares a stored value with (the two are compared as
    text). A FinOps coverage or amount a row holds as a number is read through
    its text, as before; one that is NaN or an infinity is rejected with the
    message of text that is no number, where it was rejected with the message
    of a number out of range.
  - A JSON number no float holds is no number. A whole number of more than 308
    digits, too large for a float, raised `OverflowError` in a messaging
    retention, a messaging number field, a number a scorecard rule compares
    and a size Azure Migrate reports of a disk, a memory, a processor count or
    a datastore; it is now no number there. `NaN` and an infinity, which
    Python's JSON reader accepts, are no number in the same places: a
    retention or a number field of either gave no field before, an infinite
    Azure Migrate size was kept, and a scorecard rule compared with either,
    while a rule that states either as its own number is refused when the
    rules are loaded, where it loaded. The days since a rotation, which the
    posture step reads from the engine's own view, raised `OverflowError` on
    an infinity; that is now no count, as text that is no number is.
    A figure a store answers is read in one way: as text in the forms above,
    or as an `int`, a `float` or a `Decimal` the driver gives, and it is a
    finite number or none. Every finite number in ASCII of at most 64
    characters is read as before. For the days since a rotation, text with an
    underscore or the digits of another script, or longer than 64 characters,
    was the count and is none. For a data quality score and the soak hours the
    API serves, `nan` and an infinity, as text or as a number, were the score
    and the hours, which a JSON answer cannot hold; the score is now none and
    the hours are left out, as for text that is no number, and so is text with
    an underscore, the digits of another script or more than 64 characters.
    For a data quality count, `nan` and an infinity raised and are now nought.
    A flag and bytes, which `float` reads as 1, 0 and the number in the bytes,
    are no number in those three. So is any other value that is not text, an
    `int`, a `float` or a `Decimal`, such as a fraction or an object only
    `float` could read; and a whole number too large for a float, held as an
    `int`, which raised at the score, the hours and the count, is none, left
    out and nought. Neither comes from the drivers the project declares; a
    driver that answers scalar types of its own (numpy, pyarrow) needs them
    added to `number_of` first. A candidate's score and the hours of a frozen
    soak, which the engine's own statements compute, are read the same way and
    have to be there: where `nan`, an infinity, an underscore, the digits of
    another script, a flag or bytes went on into the clustering or the soak's
    record, the run fails with `ValueError`, as it did for text that is no
    number, and a null fails with `ValueError` where it failed with
    `TypeError`. The space about a number is unchanged everywhere. A place
    that converted the text as it came takes the space `float` takes off; a
    place that strips the text first takes the space `str.strip` takes off,
    which is that and the four separators U+001C to U+001F. So a number with
    one of the four about it is no number in a messaging retention or number
    field, a masked cost, the acceptance check's wait and a figure a store
    answers, and is the number in a FinOps coverage or amount, a ServiceNow
    amount, a scorecard's number and the backfill comparison, each as it was.
  - A pattern's `\d` is the ASCII digits. Thirty-two patterns of `src/` and
    `scripts/` that matched a digit with `\d` match `[0-9]`: each matches the
    same ASCII text as before, and the digits of another script, which `\d`
    matched, are no digit. A cluster's versions are ordered by their ASCII
    numbers: a digit of another script was read as a number and is now part of
    none; a number of nineteen digits or more leaves the version without
    numbers, ordered below those that have them; one of more than 4,300 digits
    raised `ValueError`. Written with the digits of another script, these are
    no longer matched: the expiry date of a C4 or risk exception and a
    `dd-mm-yyyy` date sent to Entrio (refused), the day of a security finding
    and of an operating system's end of support (not kept), a risk ID, a risk
    reference in a pull request, a CVE ID, the number a decision file's name
    begins with, a Google Cloud zone, folder, organisation, project number,
    service agent and default compute service account, the version word of a
    Google Cloud role, the weight after a service's name in an OpenShift
    route, the version of the installed Postgres pool, and in the scripts a
    backlog heading, a Jira issue key and an ADR number of the public export.
    Two patterns keep `\d`, excused by name in the test: the lookaheads that
    end a tier's number in `src/ardoq_sync/sync/mapper.py`, where `[0-9]`
    would have matched more, so `tier 1` before a digit of any script is still
    no tier 1.
  No source, server or operator writes a number in any of these ways; the
  changes remove the ways to fail.
- The Ardoq test double no longer copies its stores for each request. A push
  of 6,000 nodes through it takes a twelfth of the time. It still reads its
  look-ups from the store once a request, because tests write to the stores
  directly, and it copies the stores when it refuses a request, so that a
  record a test held from before is not the store's afterwards, as before.
  Nothing a test can observe of it differs.
- A list of sources or of flagged features that is a judgement is still kept
  by hand. `docs/adding_a_source.md` names each, and a test fails when a source
  with the `cloud` trait is absent from one without a reason.
- A connector whose tree read returns `None` fails its read: the source is
  recorded in the run's failed sources and failed trees, nothing of it is
  aligned and nothing is sent to change any environment. Before, `None` was
  read as an empty tree: nothing was recorded as failed, the aligner warned
  that the source "returned no tree; its components are treated as orphans",
  and only the deletion breaker, which holds a deletion back when too much of
  a source goes missing in one run, kept its components. No connector returns
  `None`.
- A connector is asked for its tree by its class. A read patched onto one
  object of a class without a tree is not seen, so a test double is a class
  that overrides the read.
- A source offers costs, designs, policy results, bindings or unloaded inputs
  only when it has every member of the protocol. A double with half of one is
  passed over, where the probes read whichever attribute it had.
- Until items 6 to 8 are built the tree stage still runs its steps inline, and
  the tables of the guides are still written by hand.
- Each later item removes a hand-kept list only after a test has compared the
  built list with it, so an item can be reverted alone.

## Alternatives considered

- **Rewrite the tree stage in one change.** Rejected: nothing could show that
  it pushed what it pushed before. The registries are introduced behind the
  same calls and compared with captured payloads.
- **Keep the look-ups of the test double between requests.** Rejected: tests
  rename, add and delete records in its stores directly, and a look-up kept
  between requests would answer from before the write.
- **`int()` in a `try`.** Rejected: `int` reads digits of other scripts, spaces
  and underscores, so the same text would be a number in one place and an
  identifier in another.
- **Change the default of a connector that reports nothing to "nothing was
  read".** It is the safer default and it changes behaviour: a source would
  stop deleting. It is left for a decision of its own.
