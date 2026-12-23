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
   written once as the flags that are read first (`read_order`). A row also
   names the `sources` a workspace is asked for only while its product is on.
   The use-case catalogue and the blueprint read their products and those
   sources from the rows, which load no flag client (item 7). One place
   cannot load the rows and names the products itself, held to the rows by a
   test: the bootstrap, which runs without the package (ADR 0013).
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
6. **Step registries.** The tree stage runs two ordered lists. The modules
   that run them import no connector and name no connector class, source
   constant or feature flag, in the forms a test checks; what they still say
   of single sources is listed with that test, at the end of this item.
   - **`TREE_STEPS`** (`src/ardoq_sync/sync/tree_steps.py`) is what is done
     to one tree for one feature or one source. A step is an object of
     `TreeStep` (`src/ardoq_sync/sync/tree_step.py`) with a `name`, a `phase`
     (`READ`, `BEFORE_COPY`, `AFTER_COPY` or `AFTER_PUSH`: where it stands
     relative to the Bronze copy and the push), `applies(source, run)` and
     `stamp(run, connector, nodes)`. Two more hooks are optional:
     `read_ahead(run, ordered)`, for a step that must read one tree before any
     is pushed, and `finish(run, ordered)`, once every tree has had its turn.
     The runner runs the steps of a phase in the order listed and only those
     that say they apply; a step decides that from the source's name or
     traits and its own flag. A step keeps nothing on itself: what it
     remembers within a run is a note of its own type on the `TreeRun`.
   - **`LINK_STEPS`** (`src/ardoq_sync/sync/link_steps.py`) is every kind of
     link between trees. A `LinkStep` has a `name` and `reconcile(run)`, which
     returns the references it could not resolve; the run adds them up.
   - **The order of both lists is the order the code ran in before**, and a
     test pins each by name. A step moved in a list is a change of behaviour.
   - **The order trees are pushed in is data.** A source's description names
     its `stage` (one of `PUSH_STAGES` in
     `src/ardoq_sync/source_descriptors.py`, where the reason for each stage's
     place is written); `src/ardoq_sync/sync/push_order.py` sorts by it and
     keeps the given order within a stage. A stage is used and not a list of
     the sources a source runs after: the former order was a sort by seven
     terms, which is a stage, and a test compares the two for every pair of
     sources.
   - **A source built from the others' trees says itself why it cannot be
     built**: `SourceConnector.withhold_reason(run)` returns the reason, safe
     to log, or `None`. The product reference and the scorecards implement
     it; the run asks every connector with a tree and logs the reason, which
     it makes safe to log once more where it is logged: a reason is a value
     a connector wrote.
   - **A step that reads a flag reads it as the runner did.** The two stamps
     the runner called for every tree, which read their flag before they
     asked the source (the cluster's cloud footing and the exposure
     criticality), read it first in `applies` too, so the flag is read for
     every tree. A flag service that cannot answer therefore stops the stage
     at the first tree, before anything is copied or pushed, whichever
     sources the run holds.
   - **The alignment of a tree takes one value**, the frozen `TreePush`, with
     the run's state and the aligner.
   - **What a runner asked a source's name for is asked of data**: the owner
     a source pushes a type under (`owned_apart` on its description), a
     reference type a feature's sources own (`owned_reference` on its row of
     the feature manifest), what the mapper is told of single fields
     (`STRUCTURED_PATH_PREFIXES`, `PATH_ONLY_FIELDS`, `KEPT_WHILE_UNREAD` and
     `KIND_TYPE_KEYS` in `src/ardoq_sync/default_registries.py`) and the
     run's own switches (`src/ardoq_sync/sync/run_switches.py`).
   - **What is checked, and what is not.** `tests/test_runner_hygiene.py`
     reads twelve modules of `src/ardoq_sync/sync/`
     (`manager.py`, `manager_trees.py`, `tree_alignment.py`, `aligner.py`,
     `multi_client.py`, `masked_client.py`, `tree_step.py`, `push_order.py`,
     `trees_so_far.py`, `tree_copy.py`, `link_steps.py` and
     `flat_catalogues.py`)
     and fails when one of them imports a connector module or the connectors
     package, by an absolute or a relative import or through `importlib`;
     names a connector class other than the abstract one, in an `isinstance`,
     an `issubclass`, a `type(c) is`, a `match` or as text; imports a name
     whose value is a source's name, some sources' names or a connector
     class; binds or imports a `SOURCE`, `SOURCE_NAME`, `*_SOURCE`,
     `*_SOURCE_NAME` or `*_SOURCES` constant; names a feature flag or holds a
     flag's key as text; holds a source's name as text, in any case;
     decides by the name or the module of an object's class; names a push
     stage or compares with one's value, outside `push_order.py`, which sorts
     by the stages and is excepted; or probes with `getattr` or `hasattr` for
     a member of the connector contract by name. It does not
     find a source reached through a collaborator that is not a connector,
     and three stand outside it: `sync/manager.py` keeps the one connector
     that is read as changes (Entrio's) and builds its enrichment, and
     `sync/flat_catalogues.py` builds its alert reader; `sync/aligner.py` holds `RETIRED_SOURCES`, an owner no
     source writes under any more, which the test excepts by name; and
     `sync/manager_trees.py` asks its design collaborator about the one
     source whose tree is the designs. `link_steps.py` holds the list of
     link steps and the function that runs it, so its two steps named as
     their sources are excepted and the link classes it lists are each
     about one source. The lists of steps (`tree_steps.py`, `tree_stamps.py`,
     `cmdb_steps.py`) are where a source is named and are not read. Nor can
     the test see a name put together at run time or a source's name inside
     a longer text; its docstring lists what it does not claim. The same test reads the catalogue
     path (`manager.py`, `manager_handoff.py`, `flat_catalogues.py`,
     `lifecycle.py`, `native_delta.py`) and fails when one of them asks a
     collaborator what it is: an exact type compared, `DatabricksStore` or
     `LifecycleOrchestrator` checked for, or a member looked for by a
     literal name.
7. **Imports point one way.** The package is six layers, bottom first:
   - *leaves*: `utils/`, `read_surface.py`, `catalog_identity.py`,
     `quality_bands.py`, `field_model.py`, `csdm.py`,
     `servicenow_vocabulary.py` and the attribute modules. They import each
     other and nothing else of the package;
   - *models*: `models.py`;
   - *descriptions*: `source_descriptors.py`, `feature_manifest.py`,
     `default_registries.py` and the field catalogues they are built from;
   - *engine parts*: the connectors, the store, masking, the canonical model,
     the architecture checks, the domain packages, the settings and the
     registries;
   - *the sync*: `sync/`;
   - *entry points*: `main.py`, `migration.py`, `cli_arguments.py`.

   A module imports from its own layer or a lower one. The API and the MCP
   server stand beside the stack: they import each other, the lower three
   layers, and of the engine parts only `architecture`, `canonical`, `intel`,
   `store`, `registries`, `engine_settings` and `settings_sources`, none of
   which holds an Ardoq token or a connector's client. They import nothing of
   the sync, of a connector or of `config.py`, and loading them loads no
   module of either package. A name two layers need lives in the lower one:
   the names of the read surface in `src/ardoq_sync/read_surface.py`, the
   flag keys in `src/ardoq_sync/utils/flag_keys.py`, the ServiceNow words the
   canonical model shares with the connector in
   `src/ardoq_sync/servicenow_vocabulary.py`, the identity and hash of a
   catalogue item in `src/ardoq_sync/catalog_identity.py`. Nothing is
   re-exported from where it was. `tests/test_import_direction.py` holds the
   table, reads every import wherever it is made, and has no list of
   exceptions; `docs/ardoq_sync_architecture.md` draws it. With the flag keys
   apart from the flag client, the feature row gains `sources`, and the
   products of the use-case catalogue and the sources each product brings are
   read from the rows.
8. **One module for text.** `src/ardoq_sync/utils/text.py` holds the few
   ways text from outside is made fit to keep: `one_line(value, controls)`,
   `bounded(value, limit)`, `words_within(text, limit)`,
   `clipped(value, limit)` and `markup_as_words`. Four sets of control
   characters are in use (ASCII's own; with the C1 block; with the line and
   paragraph separators; with the marks that reorder text) and they stay
   four: the module names them side by side and each reader passes the one
   it always used, with its own limit. Making them one would change what
   readers write and is left out (item 10). `words_within` cuts at any
   space unless it is told `ascii_spaces_only`, which Azure Migrate's
   `words_of` passes, as only ASCII's space was ever a place to cut there. No
   reader's answer changes.
9. **Generated tables.** The flag and source tables of the guides are written
   from the rows and the description, and CI fails on a stale one, as it does
   for `docs/cmdb_data_elements.md` (ADR 0045).
10. **What is left out.** One set of control characters for every reader,
    cuts that leave part of a word, the rename a same-named node causes,
    identifier columns in masked views and the retirement of further flags
    each change behaviour. Each is a decision of its own.

Items 1 to 8 are built as this record states them, with the removal of the
dead constants and a faster Ardoq test double. Item 9, the generated tables,
is not built yet; it is built in a pull request of its own.

## Design patterns the pipeline uses

A developer changing the pipeline should recognise these and extend them
instead of adding a second way.

| Pattern | Where | What it gives |
|---|---|---|
| Descriptor, and lists built from it | `src/ardoq_sync/source_descriptors.py` (ADR 0040); `src/ardoq_sync/feature_manifest.py`; `src/ardoq_sync/cmdb_first/data_elements.json` (ADR 0045) | A source, or a data element, is described once; nothing else lists it by hand |
| Registry | `src/ardoq_sync/default_registries.py`, `src/ardoq_sync/sync/gated_defaults.py`; `TREE_STEPS` in `src/ardoq_sync/sync/tree_steps.py` and `LINK_STEPS` in `src/ardoq_sync/sync/link_steps.py` | Behaviour is added by adding a row, not a branch |
| Plugin discovery | `src/ardoq_sync/sync/connector_discovery.py` | A connector module is found by being there; no list of connectors exists |
| Declarative source | `src/ardoq_sync/declared_sources/` (ADR 0041) | A source that is a set of listings is a JSON file, with no code |
| Template method | `SourceConnector` in `src/ardoq_sync/connectors/base.py` | The run takes every connector through the same calls (`create`, `fetch_data`, the tree, `release_run_data`, `close`); a connector fills in what it needs and inherits the rest |
| Strategy | `TreeStep` in `src/ardoq_sync/sync/tree_step.py`; the listing rows of `src/ardoq_sync/connectors/cloud_network_aws.py`; `EntrioDeltaSource` in `src/ardoq_sync/sync/native_delta.py` is a protocol with one implementation today, so it is a seam for a second way and not yet a choice between two | One of several ways to do a step is chosen by data, and each way decides for itself whether it applies |
| Adapter | Each module of `src/ardoq_sync/connectors/` | A source's own shapes become `ResourceNode`, the one shape the sync knows |
| Facade | `ArdoqMultiClient` in `src/ardoq_sync/sync/multi_client.py`; `DatabricksStore` in `src/ardoq_sync/store/databricks.py` over `VolumeFolder`, `StateFile`, `CatalogFiles`, `RawFiles` and `KeptFiles` | One call delivers to every Ardoq environment in priority order; one object is the store, and each kind of file has one small class behind it |
| Protocol (structural interface) | `CatalogStore`, `CatalogStager` and `CatalogLifecycle` in `src/ardoq_sync/sync/catalog_contract.py`; `ArdoqTarget` in `src/ardoq_sync/sync/client.py`, which the aligner calls; the connector protocols of `src/ardoq_sync/connectors/contract.py` | Code asks a collaborator for what it does, never what class it is, so a subclass, a wrapper and a test double all take the same path |
| Layered imports | `LAYERS` in `tests/test_import_direction.py` | A module imports from its own layer or a lower one; the API's side imports no part of the sync |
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
- A step is asked whether it applies before it is run. The functions the
  runner called for every tree, each of which returned at once for a source
  that was not its own, are no longer called for such a source; a test stamps
  every seeded tree with each of those eight steps where it does not apply
  and finds it unchanged. The flags are read as they were: the two that
  were read for every tree before the source was asked still are, and a test
  holds that a flag service that cannot answer either of them stops the stage
  before any tree is copied or pushed.
- The order of the push, the Bronze and canonical copies of a source without
  canonical tables, and the trees the product reference waits for are decided
  by the source's name through its description, where the class of the
  connector decided them. Every connector bears the name its class always
  had, so a run is ordered as before; a test double of one class under
  another's name is treated as its name says.
- The connector that is read as changes is found by its description
  (`sync_mode`), where the module of its class was compared with a string.
- The run's catalogue path asks its store and its lifecycle for a protocol
  (`src/ardoq_sync/sync/catalog_contract.py`). A store that subclasses or wraps
  `DatabricksStore` stages its catalogues on disk as the store itself does,
  where the check of its exact class sent it down a path that kept them in
  memory. Only test doubles took that path; it is gone, and the doubles
  implement the protocol.
- The aligner calls its destination through `ArdoqTarget`
  (`src/ardoq_sync/sync/client.py`), which declares what it looked up by
  name: `held_as_modelled`, `stored_forms`, `mark_unread_components` and
  `reconcile_carried_orphans`. `ArdoqClient` answers the three it lacked as
  the aligner did in its place: what the one environment holds, each name
  under itself, and nothing to catch up. The canonical stager always stages a
  run as one transaction of its store; removing the files one by one was
  reached by test doubles alone and is gone.
- The registry validator logs under the name of the module it moved to,
  `ardoq_sync.registry_validator`. A filter by logger name must take it.
- A name that moved to a lower layer is imported from there and from nowhere
  else: `ardoq_sync.sync.field_model` is `ardoq_sync.field_model`,
  `ardoq_sync.sync.evidence_views` is `ardoq_sync.store.evidence_views`,
  `ardoq_sync.connectors.entra_graph` is `ardoq_sync.utils.microsoft_paging`,
  `ardoq_sync.utils.registry_validator` is `ardoq_sync.registry_validator`,
  and the flag keys are in `ardoq_sync.utils.flag_keys`. No document, example
  or script imported one from its old place, so none is kept there.
- Until item 9 is built the flag table of
  `docs/ardoq_sync_config_management.md` and the source table of
  `docs/adding_a_source.md` are still written by hand; a test already holds
  the second to the description.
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
