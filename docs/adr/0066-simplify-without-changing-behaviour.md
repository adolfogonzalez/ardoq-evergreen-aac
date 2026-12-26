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
   Item 2 sets out to change an answer. Every
   difference of the whole feature, that one included, is listed once under
   "Every difference of behaviour".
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
     `default_registries.py`, the field catalogues they are built from, and
     `doc_tables.py`, which writes the guides' tables from them (item 9);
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
   readers write and is left as it is (see "Left as it is, and why").
   `words_within` cuts at any
   space unless it is told `ascii_spaces_only`, which Azure Migrate's
   `words_of` passes, as only ASCII's space was ever a place to cut there. No
   reader's answer changes.
9. **Generated tables.** A table of a guide that restates what the code
   holds is written from the code. `python -m ardoq_sync.doc_tables`
   (`src/ardoq_sync/doc_tables.py`, standard library and the descriptions
   only) replaces what stands between two marker lines,
   `<!-- generated:<name> by python -m ardoq_sync.doc_tables -->` and
   `<!-- /generated:<name> -->`, and leaves the rest of the page alone. Four
   parts exist:
   - `flags` in `docs/ardoq_sync_config_management.md`: every flag of
     `src/ardoq_sync/utils/flag_keys.py` in the order defined, its default
     (`On` for the six of `ON_UNLESS_SET` there, ADR 0044), and the flag it
     needs (`FLAG_NEEDS`). The last cell, what the flag gates, is a sentence
     no code holds: the command keeps it from the page and fails for a flag
     whose cell is empty, so a new flag cannot go undescribed;
   - `sources` and `workspaces` in `docs/adding_a_source.md`, from `SOURCES`
     and `WORKSPACES`;
   - `source-names` in `README.md`, the display names of the listed sources.

   With `--check` the command changes nothing and exits 1 with the difference
   when a page is stale. That check is a quality gate: a step of CI, a
   pre-commit hook and a line of `CONTRIBUTING.md`. `ON_UNLESS_SET` is read
   by no code of a run; a test holds every `is_enabled(..., default=...)` of
   the package to it. The tests that held the hand-written tables to the
   code are retired, as the check does that now.
10. **What is left out.** Whatever would change behaviour, and whatever a
    cut would not make simpler. "Left as it is, and why" lists each.

Items 1 to 9 are built as this record states them. Four things the items rest
on were built with them:

- **The store is one object over five collaborators.** `DatabricksStore`
  (`src/ardoq_sync/store/databricks.py`) was one class of 76 methods at the
  size limit. It passes each call to `VolumeFolder`
  (`store/volume_folder.py`: paths inside the base folder, atomic and
  exclusive writes), `StateFile` (`store/state_file.py`: the sync state),
  `CatalogFiles` (`store/catalog_files.py`: catalogues and publish files),
  `RawFiles` (`store/raw_files.py`: raw copies, carried kinds and exports)
  and `KeptFiles` (`store/kept_files.py`: evidence, backups and archives).
  Callers hold the same object and call the same methods.
- **The catalogue path asks for a protocol.** `CatalogStore`,
  `CatalogStager` and `CatalogLifecycle`
  (`src/ardoq_sync/sync/catalog_contract.py`) replace the tests of a store's
  or a lifecycle's exact class, and `ArdoqTarget`
  (`src/ardoq_sync/sync/client.py`) declares the four members the aligner
  looked up by name.
- **The manager hands on what is not its own.** The flat sources go to
  `FlatCatalogues` (`src/ardoq_sync/sync/flat_catalogues.py`), the tree as
  read to `src/ardoq_sync/sync/tree_copy.py` and the threat matching to
  `src/ardoq_sync/sync/tree_threats.py`.
- **Housekeeping.** Four constants nothing referenced and two functions only
  tests called are removed, and the Ardoq test double is faster.

## What moved and what replaced what

The changelog names each change in a sentence; the full lists are here.

**Names moved to a lower layer (item 7).** None is re-exported from where it
was.

| Now in | What | Was in |
|---|---|---|
| `src/ardoq_sync/read_surface.py` | The table, view and category names of the read surface, the typed evidence views' columns, `run_started_at` | `sync/unity_catalog.py`, `sync/read_model.py`, `sync/evidence_views.py` |
| `src/ardoq_sync/store/evidence_views.py` | The whole module | `sync/evidence_views.py` |
| `src/ardoq_sync/store/read_model_tables.py` | The read model's tables as data; the publisher stays | `sync/read_model.py` |
| `src/ardoq_sync/utils/flag_keys.py` | Every `FF_*` key; the client stays | `utils/feature_flags.py` |
| `src/ardoq_sync/feature_manifest.py` | `FLAG_NEEDS`, `in_effect`, `decided_or_read`, `PRODUCT_SOURCES` | `utils/feature_flags.py`, `architecture/ardoq_blueprint.py` |
| `src/ardoq_sync/catalog_identity.py` | `IDENTITY_KEYS`, `catalog_content_hash`, `GC_STALE_DAYS_LIMIT` | `sync/lifecycle.py` |
| `src/ardoq_sync/quality_bands.py` | The quality bands | `sync/node_quality.py` |
| `src/ardoq_sync/servicenow_vocabulary.py` | `RELATIONSHIP_TYPES`, `record_node_id`, `runtime_binding`, `FISCAL_PERIOD`, `DERIVED_COST_PREFIXES` | `connectors/servicenow_records.py` |
| `src/ardoq_sync/field_model.py` | The whole module | `sync/field_model.py` |
| `src/ardoq_sync/registry_validator.py` | The whole module, and so its logger's name | `utils/registry_validator.py` |
| `src/ardoq_sync/utils/microsoft_paging.py` | The whole module | `connectors/entra_graph.py` |
| `src/ardoq_sync/models.py` | `FOUND_GONE_FIELD`, `is_found_gone` | a module of a higher layer |
| `src/ardoq_sync/utils/dog_tag.py` | The dog-tag key lists | a module of a higher layer |
| `src/ardoq_sync/utils/resource_ids.py` | `arn_tail`, `gcp_alias_keys` | a module of a higher layer |
| `src/ardoq_sync/utils/tree_roots.py` | `Scopes`, `root_of` | a module of a higher layer |
| `src/ardoq_sync/architecture/drift.py` | `resource_keys` | a module of a higher layer |
| `src/ardoq_sync/data_architecture/sensitivity.py` | `sensitivity_rank` | a module of a higher layer |
| `src/ardoq_sync/source_descriptors.py` | `RUNTIME_SOURCES` | a module of a higher layer |
| `src/ardoq_sync/architecture/ardoq_use_cases.py` | `SERVICENOW_PRODUCTS`, built from the rows | `default_registries.py`, a third copy only tests read |
| `src/ardoq_sync/store/kept_files.py`, `store/state_file.py`, `store/catalog_files.py` | `BACKUP_FILENAME`; `RESTORES_STATE_KEY`, `redact_state`; `PUBLISH_DIRNAME` | `store/databricks.py` |

**Text helpers replaced (item 8).** `utils/text.py` replaced the three
identical strip-and-slice helpers of the Azure Migrate and active-placement
readers; ten more uses of `value.strip()[:limit]` (GCP tags, cloud networks,
data stamps, ARNs, messaging names and fields, vSphere properties, a declared
source's fields); the two three-dot clips (`sync/cmdb_first.py`,
`connectors/iriusrisk.py`); the two Lucidchart one-line readers; and the
control-character pattern that several modules each compiled for themselves. `words_within` came
from `utils/bounded_lists.py`. `words_of` of
`connectors/servicenow_records.py` is `upper_snake`, which is what it
returns. The four sets are `ASCII_CONTROLS` (with `ASCII_CONTROL_RUNS`),
`LATIN_CONTROLS`, `LINE_CONTROLS` and `DIRECTION_CONTROLS`.

**Checks of a collaborator's class removed.** From `sync/manager.py`, two
`type(self.store) is DatabricksStore and hasattr(self.store, "_batches")`
tests, the `type(self.lifecycle) is LifecycleOrchestrator` test and two
`getattr(self.lifecycle, ...)` probes; from `sync/native_delta.py`, an
`isinstance` test; from the lifecycle, `_uses_disk_staging` with the
in-memory staging only a mock store reached; from the aligner, four `getattr`
lookups; from the canonical stager, the file-by-file removal only test
doubles reached; and the descriptor that made thirteen fields of the run
state look like the manager's own, which are read as `manager.state.<name>`.

**Removed outright.** `FOLD_NONE`, `_SUBNET_MARK`, `API_KINDS`,
`NAME_CORRECTIONS`, `servicenow_sam.eol_software_names` and
`security_findings.readers.aws_records`.

**Test doubles.** `tests/_catalog_doubles.py` (the catalogue protocols in
memory), `tests/_ardoq_doubles.py` (the aligner's destination) and stub
connectors in place of the mocks that stood in for a connector. A double implements the contract it
stands in for; none is looked for by the engine.

**How "no behaviour change" was shown.** Each step compared what the code
produced before and after: the events and payloads the tests build, captured
by a plugin over the test modules that reach a connector, the manager or the
tree stage; a replaced function's answers over one set of inputs (5,055
answers of 45 text readers; 120 combinations of the flags); one scenario of calls
across the store's public methods, whose answers, errors, log lines and files
were equal byte for byte; the Ardoq test
double of before and after over 225,000 random requests; every text literal
that reads as SQL; and mutants of each changed line, each survivor leading to
a test or shown equivalent.

## Left as it is, and why

Things a reader may expect this record to have changed. Each is here so that
a later feature, or a review of test coverage, can find it.

| What | Why it stays |
|---|---|
| `sync/masked_client.py`, `sync/aligner.py`, `sync/multi_client.py`, `sync/client.py` and `sync/unread_kinds.py`, each over 1,000 lines | Each was read for a collaborator with its own state and a narrow interface. None was found: a cut would make a second half that shares the first's fields. They are under the limit; the next feature that adds to one must look again |
| The default of a connector that reports nothing: "everything was read" | The safer default, "nothing was read", would stop a source deleting. It is a change of behaviour and a decision of its own |
| Entrio named in `sync/manager.py` (the one connector read as changes, and its enrichment) and in `sync/flat_catalogues.py` (its alert reader) | One source is read this way. A registry for one entry would hide it without removing it |
| `RETIRED_SOURCES` in `sync/aligner.py` | An owner no source writes under any more, which only the aligner's clean-up reads; the runner test excepts it by name |
| The design collaborator of `sync/manager_trees.py` asking about the one source whose tree is the designs | The same: one source, one question |
| Four sets of control characters in `utils/text.py`, not one | Each reader removes the set it always removed. One set would change what readers write |
| `clean_text` of `intel/models.py`, of `connectors/identity_values.py` and of `security_findings/model.py` | Three functions of one name and three meanings: the first makes text safe to log and cuts it, the second also replaces mail addresses whole, the third is `one_line` with the spaces collapsed. One function would change an answer; a rename is all that is left to do |
| Ten places outside `utils/text.py` that still write `.strip()[:n]` | Three cut a date to its first ten characters, which bounds no text. Seven are in readers (`connectors/ansible.py`, `connectors/azure.py`, `connectors/oci_identity_facts.py`, `connectors/terraform_governance.py`, `connectors/servicenow_records.py` twice, `utils/identity_names.py`) that have already tested the value or converted it with `str`, or go on to change the result; `bounded` gives the same answer for text and is what a new reader uses |
| The control-character pattern and the copy of `ascii_int` in `scripts/_bootstrap_validators.py` | The bootstrap runs without the package (ADR 0013), so it keeps copies; a test holds the copy of `ascii_int` to the helper |
| The API and the MCP server load `masking` | An engine part they may import loads it. It holds no token and no client, so the trust boundary is not crossed; the layer test holds what they import, not everything that is loaded |
| The lists of sources that are judgements (the orders of trust, the thirty-three lists of clouds, the decisions of `docs/adding_a_source.md`) | Nothing can build a judgement. A test holds each to the described sources, and each absence to a reason |
| The `Gates` cell of the flag table, and every other table of the guides | A sentence, or a table no data of the code holds. Only what the code states is generated |
| `EMITTERS` and `CLOSED` in `tests/test_default_registries.py`, which do not cover every source | A test now fails for a source with no type entry at all. That each type of each connector has one is checked only for the modules those two lists name |
| Cuts that leave part of a word, the rename a same-named node causes, identifier columns in masked views, the retirement of further flags | Each changes what is pushed or served. Each is a decision of its own |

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
| Generated document with a staleness check | `src/ardoq_sync/doc_tables.py` (the flag, source and workspace tables); `src/ardoq_sync/cmdb_first/page.py`; `src/ardoq_sync/architecture/diagrams.py` | A table, a page or a diagram is written from data, and a gate fails when it is stale |
| Trust boundary held by tests | The engine and the API | The API holds no secret and starts work only by triggering the job |

## Consequences

### Every difference of behaviour

This is the whole list for the feature, stated once; the changelog points
here. Anything not in it is the same as before: what is pushed to Ardoq,
every SQL statement, every API and MCP response and every audit event.

**What an operator may notice.**

- The registry validator logs under the name of the module it moved to,
  `ardoq_sync.registry_validator`. A filter by logger name must take it.

**What a run does with an input no source gives today.**

- A connector whose tree read returns `None` fails its read: the source is
  recorded in the run's failed sources and failed trees, nothing of it is
  aligned and nothing is sent to change any environment. Before, `None` was
  read as an empty tree: nothing was recorded as failed, the aligner warned
  that the source "returned no tree; its components are treated as orphans",
  and only the deletion breaker, which holds a deletion back when too much of
  a source goes missing in one run, kept its components. No connector returns
  `None`.
- **A number in outside text is read differently (item 2).** For one to
  eighteen ASCII digits, and for a number with a fraction in an ordinary
  form, every place answers as before. What differs, in full:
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
- `clean_text` of `src/ardoq_sync/security_findings/model.py` answers an
  empty text for a value that is no text, as `one_line` does, where it
  raised `TypeError`. Every caller passes a text.

**What only a test double, a subclass or a wrapper could reach.**

- The run's catalogue path asks its store and its lifecycle for a protocol
  (`src/ardoq_sync/sync/catalog_contract.py`). A store that subclasses or wraps
  `DatabricksStore` stages its catalogues on disk as the store itself does,
  where the check of its exact class sent it down a path that kept them in
  memory. Only test doubles took that path; it is gone, and the doubles
  implement the protocol.
- A connector is asked for its tree by its class. A read patched onto one
  object of a class without a tree is not seen, so a test double is a class
  that overrides the read.
- A source offers costs, designs, policy results, bindings or unloaded inputs
  only when it has every member of the protocol. A double with half of one is
  passed over, where the probes read whichever attribute it had.
- The order of the push, the Bronze and canonical copies of a source without
  canonical tables, and the trees the product reference waits for are decided
  by the source's name through its description, where the class of the
  connector decided them. Every connector bears the name its class always
  had, so a run is ordered as before; a test double of one class under
  another's name is treated as its name says.
- A step is asked whether it applies before it is run. The functions the
  runner called for every tree, each of which returned at once for a source
  that was not its own, are no longer called for such a source; a test stamps
  every seeded tree with each of those eight steps where it does not apply
  and finds it unchanged. The flags are read as they were: the two that
  were read for every tree before the source was asked still are, and a test
  holds that a flag service that cannot answer either of them stops the stage
  before any tree is copied or pushed.

**Outside a run.**

- A flag, a source or a workspace added to the code makes the check of the
  generated tables fail until `python -m ardoq_sync.doc_tables` is run, and a
  new flag until the sentence of what it gates is written. The flag table is
  in the order the flags are defined in, and gained the column `Needs`.
- The Ardoq test double is faster and a refused request is taken back from a
  record of what it changed; nothing a test can observe of it differs (see
  below).

### Other consequences

- The Ardoq test double no longer copies its stores for each request. A push
  of 6,000 nodes through it takes a twelfth of the time. It still reads its
  look-ups from the store once a request, because tests write to the stores
  directly, and it copies the stores when it refuses a request, so that a
  record a test held from before is not the store's afterwards, as before.
  Nothing a test can observe of it differs.
- A list of sources or of flagged features that is a judgement is still kept
  by hand. `docs/adding_a_source.md` names each, and a test fails when a source
  with the `cloud` trait is absent from one without a reason.
- The connector that is read as changes is found by its description
  (`sync_mode`), where the module of its class was compared with a string.
- The aligner calls its destination through `ArdoqTarget`
  (`src/ardoq_sync/sync/client.py`), which declares what it looked up by
  name: `held_as_modelled`, `stored_forms`, `mark_unread_components` and
  `reconcile_carried_orphans`. `ArdoqClient` answers the three it lacked as
  the aligner did in its place: what the one environment holds, each name
  under itself, and nothing to catch up. The canonical stager always stages a
  run as one transaction of its store; removing the files one by one was
  reached by test doubles alone and is gone.
- A name that moved to a lower layer is imported from there and from nowhere
  else: `ardoq_sync.sync.field_model` is `ardoq_sync.field_model`,
  `ardoq_sync.sync.evidence_views` is `ardoq_sync.store.evidence_views`,
  `ardoq_sync.connectors.entra_graph` is `ardoq_sync.utils.microsoft_paging`,
  `ardoq_sync.utils.registry_validator` is `ardoq_sync.registry_validator`,
  and the flag keys are in `ardoq_sync.utils.flag_keys`. No document, example
  or script imported one from its old place, so none is kept there.
- Each item removed a hand-kept list only after a test had compared the built
  list with it, so an item can be reverted alone.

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

## Note, 2026-12-22

This record was written and completed in place on 2026-12-22, while its items
were built in six pull requests the same day: each pull request stated its
item as built, and the last added the lists of what moved and of what is left
as it is. Nothing it decided was reversed. From here on it changes as every
record on the main branch does, by a dated note like this one.

## Note, 2026-12-22: a field's text

ADR 0067 decides one of the things "Left as it is, and why" lists: a field's
text is now cut between two words. The cut of a name, which is a rename, is
still a decision of its own. Of the ten places that wrote `.strip()[:n]`,
eight are left: the two of `connectors/servicenow_records.py` now strip and
cut in two steps, with the same answer, so that a column of sentences can be
read whole and cut between words.

## Note, 2026-12-25: what "Left as it is, and why" still leaves

A reading of that table against the code, row by row. What is not named here
stands as written.

- **The cuts that leave part of a word are decided.** ADR 0067 decided a
  field's text and ADR 0068 a name: both are cut between two words, and a
  component whose name the new cut changes is renamed in place, one source at
  a time, as the notes of ADR 0068 record. Of the last row, the identifier
  columns in masked views and the retirement of further flags are still
  decisions of their own.
- **The places outside `utils/text.py` that write `.strip()[:n]` are eight**,
  not ten, as the note above says: three cut a date to its first ten
  characters (`connectors/servicenow_records.py`, `architecture/drift.py`,
  `sync/posture.py`) and five are in the readers that row names
  (`connectors/ansible.py`, `connectors/azure.py`,
  `connectors/oci_identity_facts.py`, `connectors/terraform_governance.py`,
  `utils/identity_names.py`).
- **The three functions named `clean_text` are renamed**, which the row said
  was all that was left to do: `log_safe_text` in `intel/models.py`,
  `address_free_text` in `connectors/identity_values.py` and
  `single_spaced_line` in `security_findings/model.py`. No answer changes.
- **`EMITTERS` and `CLOSED` cover every source.** The five sources neither
  named (Databricks, the product reference, the architecture scorecard, AWS
  IAM and Jira) are rows of `CLOSED`, built from the constants their modules
  write; a test fails for a described source in neither list, and another for
  a literal type one of those five modules writes that is no row.
- **A feature's row may name a source that carries an attribute only with
  the flag on.** The blueprint's row for `Location` left AWS out, though the
  AWS connector writes a location while
  `feature.site_rotation_attestation.enabled` is on. AWS is in the row now,
  and `carriers` of the feature's row (`src/ardoq_sync/feature_manifest.py`)
  says that it carries the attribute only with that flag:
  `withheld_carriers` of `src/ardoq_sync/sync/gated_defaults.py` keeps the
  field none of the sync's on an AWS component while the flag is off, and
  the blueprint asks an AWS workspace for it only while the product is on.
  With the flag off nothing a run sends or a readiness check asks changes;
  with it on, a `Location` on an AWS component is emptied when the resource
  states none, as on an Azure one.
- **A reference type setting is read as ASCII digits too.**
  `parse_reference_type` of `src/ardoq_sync/setting_parsers.py`, and the two
  readers that judge a workspace as it does
  (`src/ardoq_sync/architecture/ardoq_judgement.py` and the bootstrap's
  `scripts/_bootstrap_artefacts.py`), still used `int` in a `try`, which
  this record rejected. They read `ascii_int` now. One to eighteen ASCII
  digits, with or without space about them and with leading zeros, are a
  type's ID as before, and a name is a name as before. A setting written with
  a sign (`+7`, `-7`), with an underscore (`1_0`), in digits of another
  script or in nineteen to 4,300 digits was a number and is now a name, as
  the same text already was of a type's key in Ardoq's model. No deployment
  is known to write one so.
