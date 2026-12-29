# Adding a Source

A source is a system the sync reads: a cloud, a CMDB, a repository host. This
page lists the steps every new one takes, in the order to do them, and then
what a source needs besides when it brings a feature flag and fields of its
own. It was written for a developer who has not added one before.

Every source and every Ardoq workspace is described once, in
`src/ardoq_sync/source_descriptors.py` (ADR 0040). The lists the rest of the
platform needs are built from that description, so they are never edited by
hand:

| Built from the description | Where it is used |
| --- | --- |
| The API's source catalogue | `src/ardoq_sync/api/service/source_catalog.py` |
| The workspace settings, and which sources push to each | `src/ardoq_sync/setting_parsers.py` |
| The workspace roles the Ardoq blueprint and the readiness check use | `src/ardoq_sync/architecture/ardoq_blueprint.py` |
| The names of the canonical model's tables | `src/ardoq_sync/canonical/layout.py` |
| Every group of sources that share a trait | The modules listed under "What a source is: its traits" below |

`tests/test_source_descriptors.py` checks the places that are still written by
hand. Describe the source first, run that test, and it names each place that is
missing:

```bash
pytest tests/test_source_descriptors.py
```

The tables of this page under "The sources today" and "The workspaces today",
the names of the sources in `README.md`, the flag table of
`docs/ardoq_sync_config_management.md` and the tables of `docs/evidence.md` are
written from the code, between two
marker lines. Never edit them by hand. One command rewrites them, and the same
command with `--check` is a quality gate that fails while one is stale:

```bash
python -m ardoq_sync.doc_tables
```

## The steps

1. **Describe it.** Add one `Source` line to `SOURCES` in
   `src/ardoq_sync/source_descriptors.py`: the name the connector publishes
   under, the workspace it pushes to, its API identifier, display name, kind and
   flag, and what it is: its traits, and its provider token when a trait needs
   one (see "What a source is: its traits"), and its `stage` when its tree reads
   another source's and so must be pushed after it (see "Adding a step"). The
   module refuses to load when the tables contradict each other, and says
   which line is wrong. Then run `python -m ardoq_sync.doc_tables`. A source
   put in the default workspace is also added to the sources of
   `ARDOQ_WORKSPACE_ID` that `tests/test_source_descriptors.py` pins by name.

   Most sources push to a workspace that exists. One that needs an Ardoq
   workspace of its own adds one `Workspace` line to `WORKSPACES` too, and
   that is a larger change:
   - the bootstrap's copy of the row (step 6);
   - in `docs/architect_operating_guide.md`, the workspace's row in section
     3.1, its row in section 3.2 and its name in the second guardrail, with
     its key in `WORKSPACE_KEYS` of `tests/test_architect_operating_guide.py`;
   - the number of workspaces wherever it is written: `README.md`, that guide
     and `tests/test_ardoq_readiness.py`.
2. **Name its flag.** Add `FF_CONNECTOR_<NAME>` to
   `src/ardoq_sync/utils/flag_keys.py`, with the flag key the description
   gives, and the key to `FLAG_KEYS` in `tests/test_feature_flags.py`. A new
   connector is off until its flag is switched on. Run
   `python -m ardoq_sync.doc_tables`: it adds the flag's row to
   `docs/ardoq_sync_config_management.md` and fails until you have written,
   in the last cell of that row, what the flag gates. Name the flag in
   `docs/architect_operating_guide.md` as well, in the row of the source's
   workspace, and in `CONNECTOR_FLAGS` of
   `tests/test_architect_operating_guide.py`.
3. **Give it settings.** A setting is written in three places, and
   `tests/test_engine_settings.py` names one that is missing:
   - a field in `src/ardoq_sync/engine_settings.py`, such as
     `<name>_ardoq_workspace_id` for a workspace of its own, with
     `field(default=None, repr=False)` for a credential;
   - its name in capitals in the tuple of the same module that says how it is
     read: `_OPTIONAL_BASE_URLS` for an address, which is then validated, or
     `_OPTIONAL_TEXT` for any other text;
   - the same name, with its type, on the `Config` class of
     `src/ardoq_sync/config.py`.

   A credential is read at run time through the settings; it is never written
   into a file. Describe each setting in the table of its kind in
   `docs/ardoq_sync_config_management.md`.
4. **Write the connector.** Add `src/ardoq_sync/connectors/<name>.py` with a
   subclass of `SourceConnector` (`src/ardoq_sync/connectors/base.py`). It is
   found by itself (`src/ardoq_sync/sync/connector_discovery.py`); there is no
   list of connectors to add it to. "What a connector must implement" below
   lists its members. Requests go through
   `create_session_with_retries()` or `PerThreadSession`, to a URL that passed
   `validate_url()`. Three tests then ask for the connector by name:
   - its class in `CONNECTOR_CLASSES` of `tests/test_connectors_common.py`,
     which runs the checks every connector must pass;
   - a tree it builds in `TREES`, under the source's name in `CASES`, of
     `tests/test_masked_connector_payloads.py`: at least two nodes, with a
     host name, an address or the like among their values, so that what the
     connector sends to a masked DEV or QA environment is searched for them;
   - a word it writes where a value is missing, held in a constant named
     `UNKNOWN`, `NOT_REPORTED`, `NOT_SET` or the like, in `PLACEHOLDERS` of
     `src/ardoq_sync/masking/names.py`
     (`tests/test_masking_classification.py`), so that masking keeps the word
     and never takes it for a name.

   A repository that keeps a tree or a map of the package's modules has a
   test that names the new module until it is added there.
5. **Map its types.** Add its record types to the type registry in
   `src/ardoq_sync/default_registries.py`, so each becomes an Ardoq component
   type. A key is `<Source>_<resource type>_<depth>`.
   `tests/test_source_descriptors.py` fails while the source has no entry at
   all; it cannot tell that one type of several is missing, so add the
   connector's module to `EMITTERS` in `tests/test_default_registries.py`,
   which then names each type the module writes that has no entry. Say how
   the names of its components are masked: add the source under
   `component_names.sources` in `src/ardoq_sync/masking/classification.json`,
   with the kind of each type whose name is not a name to mask.
   `tests/test_masking_classification.py` fails for a source of the type
   registry that is not listed there.
6. **Let the bootstrap ask for it.** Add its parameters to
   `scripts/platform_parameters.example.json`, its name to
   `SURVIVORSHIP_SOURCES` in `scripts/_bootstrap_validators.py` when the
   canonical model keeps tables for it, and, for a workspace of its own, the
   workspace's row to `WORKSPACES` in `scripts/_bootstrap_fields.py`. The
   bootstrap runs without the package installed, so it keeps copies;
   `tests/test_source_descriptors.py` and `tests/test_bootstrap_outputs.py`
   hold them to the package.
7. **Test it.** Add `tests/test_connector_<name>.py` against a fake of the
   source's API, and list it in `docs/testing.md`. Say there whether the
   connector has been run against a live system. Add its row to
   `SOURCE_EVIDENCE` in `src/ardoq_sync/evidence_records.py`: the tests that hold
   it, the dated entry of the test log if it was read for real, and what is still
   to be proven; then run `python -m ardoq_sync.doc_tables` (ADR 0081). A
   feature flag needs a row in `FEATURE_EVIDENCE` the same way.
8. **Document it.** Add its row to `docs/ardoq_sync_capabilities.md` and an
   entry to `CHANGELOG.md`.
9. **Run the gates.** `CONTRIBUTING.md` lists them. The ones a new source
   most often fails are the test of step 1,
   `python -m ardoq_sync.doc_tables --check` and
   `pytest tests/test_connector_contract.py tests/test_feature_flags.py`.

## What a connector must implement

A connector is a subclass of `SourceConnector`
(`src/ardoq_sync/connectors/base.py`). The run reads it through the members
below and through nothing else, so a member you leave out keeps the default the
base gives it.

| Member | Must you write it | What it is |
|--------|-------------------|------------|
| `create(flags, session, settings)` | yes | The factory the discovery calls. Returns the connector, or `None` when its flag is off or a setting it needs is missing. |
| `fetch_data()` | yes | The source's records as a list of dictionaries, for the catalogue. |
| `get_ardoq_workspace_id()` | yes | The Ardoq workspace the source pushes to, from the settings. |
| `fetch_resource_tree()` | for a source with a tree | Every node of the tree in one list of `ResourceNode`; a child names its parent in `parent_id`. A node holds no children, so a node left out of the list is not pushed, and the run takes the component Ardoq holds for it as gone. A child that names a parent the list lacks is pushed without a parent, with a warning. Leave the method out for a flat source. An empty estate is an empty list; returning `None` fails the read. |
| `read_report()` | no | The `ReadReport` the connector stated during its read. Do not override it; state the report with `_state` (below). |
| `withhold_reason(run)` | only for a source built from the other sources' trees | Why the tree cannot be built from the run so far, as text safe to log, or `None`. With a reason the run reads and pushes nothing for the source and Ardoq keeps what it had. |
| `resource_tree_from(data)`, `release_run_data()`, `supports_native_delta` | no | For a connector that builds its tree from the records it already returned, keeps run data to drop, or is told by its source what changed. |
| `close()` | only to close a client of your own | Call `super().close()` in a `finally`. |

Pass the source's name to the base, as most connectors do by keyword:
`super().__init__(source_name=SOURCE_NAME, flags=flags, session=session,
settings=settings)`. It is the name of its `Source` line, written as text or
as a constant of the module.

**State what you could not read.** A kind of record the connector asked for and
was refused must be named, or the run takes every record of that kind as gone
and removes it from Ardoq. State it where the read finds out, through `_state`:

```python
self._state(unread_resource_types=frozenset({"Policy"}))
```

`_state` replaces the fields it names and keeps the others. It is the one way
to change the report: it holds a lock while it does, so two threads that state
different fields each keep what the other stated, and
`tests/test_connector_contract.py` fails on an assignment to `self._report`
anywhere but in the base. A statement replaces a field whole. A connector that
reads in several threads gathers what they could not read and states it once,
after they have finished; two statements of one field from two threads would
leave the later one alone. One field is added to as well: a tree that several
readers name states no former name at the start of its read
(`self._state(former_names={})`), and each reader adds its own with
`self._state_more_former_names(...)`.

State the report again at the start of every read, so one run's gaps do not
outlive it. A field you misspell fails `mypy` and raises when the line runs,
and the same test fails when a module that defines a connector, in any folder,
sets one of these names as an attribute of its own.

The fields, as `ReadReport` (`src/ardoq_sync/connectors/contract.py`) documents
them:

| Field | What it states |
|-------|----------------|
| `unread_resource_types` | The resource types the latest tree could not read, a listing the reader was refused. A component of one of them that the tree lacks is not gone: it is neither marked as an orphan nor deleted. |
| `unread_causes` | By resource type named in `unread_resource_types`, why it was not read where that is not the source's own listing of it: a clause for the line its components are marked with and for the run's summary. |
| `untyped_resources` | How many resources the latest tree read that the source named no type for. With any, the run takes every type the source holds anywhere for unread, and nothing of the source is marked, deleted or removed. |
| `untold_types` | Set when the source held records back and did not say of which type: the types they are not of (`but_for`), each read whole or named unread, and why, as a clause (`cause`). The run takes every other type the tree, its last copy or the source's components in Ardoq have for unread (ADR 0085). A source that can name the types it lacks states `unread_resource_types` instead. |
| `held_back` | Whether what is unread is unread because the source left records out and counted them. The kind's components then say the first such day where no earlier read is known. State it beside `unread_resource_types` or `untold_types`, never alone: by itself it keeps nothing. |
| `software_held_back` | Whether the source held back rows of installed software or of findings. No threat intelligence is removed on the word of such a read (ADR 0085). |
| `case_insensitive_types` | Whether the source names a resource type in no set case, so that two types that differ in case alone are one type wherever an unread type is matched. |
| `optional_resource_types` | The resource types whose listing is optional: while the listing stays refused, the run keeps the last whole read of each and carries it into the tree, marked as not read. It is not a list of kinds the source may lack. |
| `unread_resource_types_by_root` | The same as `unread_resource_types` for a source that reads several trees: by the ID of a tree's root node, the types it could not read under that root alone. A source that names any root, one read whole with no type included, has the run keep a record of its Bronze copy. |
| `owned_reference_types` | The reference types the source owns between components of its own tree and which the latest tree stated whole. A reference of one of them that the sync wrote, and that two whole reads in a row do not state, is deleted. State one only for a read with no gap that could hide such a reference; none by default, so nothing is deleted. |
| `carried_facets` | The parts of listed components that may go unread and are then shown as last read. |
| `former_names` | By node ID, the name an earlier release gave a node of the latest tree where it differs from the one it gives it now, so the component is renamed in place. |
| `names_as_read` | By node ID, the name the source gave a node of the latest tree that the connector itself told apart from a namesake, where it differs from the node's name. The run knows by it that the source did not rename the node, and renames its component in place when the namesake comes or goes (ADR 0069). A connector that leaves namesakes to the push states none. |

**Reads behind a flag.** Extend a class of
`src/ardoq_sync/connectors/estate_reads.py` in place of `SourceConnector` when
the connector reads placement (`PlacementReads`), the capability library
(`CapabilityReads`) or exposure, the network model and messaging
(`CloudEstateReads`).

**Something only your source has.** Costs, design documents, policy results,
runtime bindings and unloaded inputs are the protocols of
`src/ardoq_sync/connectors/contract.py`. Give the connector every member of the
protocol and the collaborator that reads it finds it; add no method to the base.

## Adding a step

Something done to a tree for one source or one feature is a step, not a branch
in the runner. `tests/test_runner_hygiene.py` reads the runner
(`src/ardoq_sync/sync/manager_trees.py`) and eleven more modules of
`src/ardoq_sync/sync/`, named in the test, and fails when one imports a
connector, names a connector class, a source constant or a feature flag, or
holds a source's name or a flag's key as text. Its docstring lists each form
it checks and what it cannot see; ADR 0066 names the three places that still
say something of one source and are outside it.

**A step on a tree** takes one module, one line and one test.

1. **The module.** Write a subclass of `TreeStep`
   (`src/ardoq_sync/sync/tree_step.py`) beside the feature it belongs to, or in
   `src/ardoq_sync/sync/tree_stamps.py`. This is one of the steps there:

   ```python
   class RoleResources(TreeStep):
       """Says on each AWS IAM role which of this run's AWS resources run as it
       (ADR 0054)."""

       name = "role_resources"

       def applies(self, source: str, run: TreeRun) -> bool:
           return source == AWS_IAM_SOURCE

       def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
           state = run.state
           source = connector.source_name
           linked = stamp_role_resources(
               source,
               nodes,
               state.pushed_trees,
               state.settings.aws_iam_resource_reference_type is not None,
           )
           if linked:
               state.log.info("[%s] Resources of this run's AWS tree run as %d roles.", source, linked)
   ```

   `applies` is the only place that says which sources the step is for: ask
   the source's traits or name and the step's own flag. Read the flag first
   and the source second, as `CloudFooting` does, when a run must stop
   before any tree is pushed if the flag cannot be read; a flag read after
   the source is not read at all in a run without that source. `phase` says when it
   runs: `READ` (once the tree is read, before anything else; a step that
   names no phase runs then), `BEFORE_COPY`
   and `AFTER_COPY` (either side of the Bronze copy, so before it for data
   Databricks should hold too) or `AFTER_PUSH` (once the tree is in Ardoq).
   A step keeps nothing on `self`; what it must remember within a run goes in
   a note, `run.note(MyNotes)`.
2. **The line.** Add the step, `RoleResources()`, to `TREE_STEPS` in
   `src/ardoq_sync/sync/tree_steps.py`, after every step whose result it
   reads, with a comment that says why it stands there.
3. **The test.** Add the name and the phase to `ORDER`, at the step's place
   in the list, and the sources to `APPLIES_TO` in `tests/test_tree_steps.py`;
   add its flag to `FLAGS` there when it has one. Test what the step stamps
   in the feature's own test module. Nothing else in that module names the
   steps one by one: the test that a stamp leaves another source's tree alone
   is held to the eight stamps the runner once called for every tree.

**A kind of link between trees** is a function that takes the run and returns
how many references it could not resolve, and one `LinkStep("name", function)`
line in `LINK_STEPS` (`src/ardoq_sync/sync/link_steps.py`); add the name to
`ORDER` in `tests/test_link_steps.py`.

**When a tree is pushed** is the `stage` of its `Source` line (one of
`PUSH_STAGES` in `src/ardoq_sync/source_descriptors.py`, which says why each
stage stands where it does). A source that names none is pushed with the
estate. Add the source to `STAGED` in `tests/test_push_order.py` when it
names one.

## A feature behind a flag of its own

A source, or a part of one, that is read, written or wanted only while a
feature flag is on is one `Feature` row in
`src/ardoq_sync/feature_manifest.py` (ADR 0066). The row names:

| In the row | Meaning |
| --- | --- |
| `flag` | The flag, off by default, as `src/ardoq_sync/utils/flag_keys.py` names it |
| `needs` | A flag that must be on too, when the feature does nothing without it |
| `product` | The name a deployment switches the feature's Ardoq fields and types on by |
| `attributes` | The default attributes only this feature writes; the sync leaves them alone while the flag is off |
| `types` | The type registry keys only this feature gives a component type to |
| `sources` | The sources a workspace is asked for only while the feature's product is on; a row that names one names a product |

These lists are built from the rows and are never edited by hand:

| Built from the rows | Where it is used |
| --- | --- |
| The flag each flag needs | `in_effect` in `src/ardoq_sync/feature_manifest.py` |
| The attributes and types withheld while a flag is off | `src/ardoq_sync/sync/gated_defaults.py` |
| The products, and the flag that switches each on | `src/ardoq_sync/sync/ardoq_readiness.py` |
| The products of the use-case catalogue (`SERVICENOW_PRODUCTS`) | `src/ardoq_sync/architecture/ardoq_use_cases.py` |
| The sources each product brings (`PRODUCT_SOURCES`) | `src/ardoq_sync/architecture/ardoq_blueprint.py` |

The flag itself is added as a source's is (step 2 of "The steps"): a
`FF_FEATURE_<NAME>` constant, its key in `FLAG_KEYS` of
`tests/test_feature_flags.py`, and `python -m ardoq_sync.doc_tables`, which
writes the flag's row with the flag it needs and waits for your sentence of
what it gates.

The module refuses to load when a row says nothing, names an attribute or
type that is not known, or needs a flag that itself needs one. Three places
are still written by hand, and a test names each when it is missing:

| What | Where |
| --- | --- |
| Which product needs each field and type | `PRODUCT_ATTRIBUTES`, `PRODUCT_TYPE_NAMES` and `PRODUCT_TYPE_KEYS` in `src/ardoq_sync/default_registries.py` |
| The reference types a product brings | `PRODUCT_REFERENCE_TYPES` in `src/ardoq_sync/architecture/ardoq_blueprint.py`; `tests/test_feature_manifest.py` holds its products to the rows |
| The product's name, for a bootstrap that runs without the package | The pattern, the count and the needs beside it in `scripts/_bootstrap_fields.py`; `tests/test_feature_manifest.py` holds them to the rows |

## A source without a connector: the mapping file

A source whose API is a set of listings, each page of which holds records with
an ID and a name, needs no connector. It is declared in a JSON file in
`src/ardoq_sync/declared_sources/`, and one reader
(`src/ardoq_sync/declared_sources/reader.py`) reads every such file (ADR 0041).
HCP Terraform is declared this way, in
`src/ardoq_sync/declared_sources/terraform_cloud.json`; copy it.

The file names, and nothing else decides:

| In the file | Meaning |
| --- | --- |
| `source` | The name described in `src/ardoq_sync/source_descriptors.py` |
| `settings` | The names of the settings that hold the base URL and the token |
| `records`, `paging` | Where an answer holds its records, and how its pages are asked for |
| `collections` | Each kind of record: the `path` it is listed at, its `type`, the Ardoq component type it becomes (`ardoqType`), where a record holds its `id` and `name`, and the `fields` to carry |
| `children` | The collections listed under each record; a path or parameter names an ancestor's value as `{Type.path.in.record}` |
| `dogTagTopics` | A list of tags in which `dog-tag-apm12345` names the record's application |

For a declared source, step 4 above is the file in place of a connector, and
step 5 is not needed: the type registry takes the types from the file. Steps 1
to 3 and 6 to 8 are the same, and `tests/test_source_descriptors.py` names any
that is missing. Only the fields the file names are carried; nothing else of a
record is kept.

A mapping file fits a source that is read with a bearer token, lists its
records in pages and is drawn as a tree. A source that needs another way of
signing in, calls that depend on each other in another way, or links between
its records needs a connector.

The few things a declared source needs that a listing cannot give are named
functions in `src/ardoq_sync/declared_sources/enrichments.py`, each behind a
flag of its own and run after the tree is read whole. HCP Terraform has two:
with `feature.terraform_state_links.enabled` on it reads the IDs of managed
resources from state (ADR 0042), and with `feature.terraform_governance.enabled`
on it reads each workspace's drift, module versions and dependencies from
listings that cannot be joined to a workspace in a mapping file (ADR 0043). Add
one only with a decision record; a mapping file itself never holds logic.

So new data comes in four steps, each in one place:

1. A listing the source's API gives: a collection or a field in the mapping
   file.
2. A value no listing holds: a named enrichment, behind its own flag.
3. A field Ardoq should show: an entry in `DEFAULT_ATTRIBUTE_REGISTRY`
   (`src/ardoq_sync/default_registries.py`) and the sources that carry it in
   the blueprint (`src/ardoq_sync/architecture/ardoq_blueprint.py`). Without
   the entry a field reaches the catalogue and not Ardoq, as HCP Terraform's
   did until ADR 0042. A report or a dashboard widget for it goes in
   `src/ardoq_sync/architecture/ardoq_use_cases.py`.
4. Where the field's value is at home: an entry in
   `src/ardoq_sync/cmdb_first/data_elements.json` (ADR 0045). It names the
   ServiceNow CMDB column that is the system of record for the data element,
   or says that only a connector holds it, and lists the sources that enrich
   it. Every field of `DEFAULT_ATTRIBUTE_REGISTRY` is named there once, and
   `docs/cmdb_data_elements.md` is written from it with
   `python -m ardoq_sync.cmdb_first.page docs/cmdb_data_elements.md`; a test
   fails when a field is missing or the page is not what the file gives.

## What a source is: its traits

A trait is a fact about a source that several modules act on. It is said once,
in the source's `Source` line, and each module in the table below asks for the
sources that have it, with `sources_with(...)` or one of the functions beside
it, where it once named them itself (ADR 0066). The lists that are still
written by hand are judgements; they are named under "The decisions that stay
written by hand" and "A new public cloud".

The module refuses to load when a source of kind `cloud` is not `runtime`, one
of kind `diagramming` is not `drawing` or one of kind `work_management` is not
`work`, when a trait that needs a provider has none, or when two sources name
one provider. The kind `cloud` does not bring the `cloud` trait: VMware is of
that kind and is no public cloud, and the test names it as the one source of
the kind without the trait.

The last column is checked against the code: a module is in a trait's row when
it names that trait's constant, or, for `runtime`, calls `provider_sources()`.
A module that takes a list from one of these modules is not in the row.

| Trait | A source has it when | Read by |
| --- | --- | --- |
| `cloud` | It is a public cloud: its resources lie in regions, and its inventory holds their network, messaging services and security findings | `src/ardoq_sync/default_registries.py` (resources tagged by depth), `src/ardoq_sync/canonical/site_rotation_views.py` (a state it supplies is of a region), `src/ardoq_sync/architecture/network_exposure_catalogue.py`, `src/ardoq_sync/architecture/cloud_network_catalogue.py`, `src/ardoq_sync/sync/tree_references.py`, `src/ardoq_sync/messaging/model.py`, `src/ardoq_sync/canonical/ai_governance.py` (whose AI resources are governed), `src/ardoq_sync/canonical/cloud_network_views.py`, `src/ardoq_sync/canonical/hosting_exposure_sql.py` (what the exposure assessment said of each cloud's resources), `src/ardoq_sync/canonical/messaging_views.py`, `src/ardoq_sync/canonical/scorecard_capability_sql.py` (which product capabilities its resources use), `src/ardoq_sync/canonical/security_findings_views.py`, `src/ardoq_sync/security_findings/catalog.py`, `src/ardoq_sync/canonical/relationships.py` (the typed flows its records state, what a messaging channel delivers to among them, are read as relationships) |
| `runtime` | It discovers running resources, and a manifest binds a container to one by the source's provider | `src/ardoq_sync/sync/runtime_resources.py`, `src/ardoq_sync/architecture/c4.py`, `src/ardoq_sync/sync/threat_engine.py` |
| `cmdb_named` | A configuration item of the CMDB names one of its resources, so what it reads enriches the CMDB's record | `src/ardoq_sync/sync/cmdb_first.py`, `src/ardoq_sync/sync/merged_records.py` (its record of a thing and the CMDB's may share one component, whose place is the first of these sources that holds it) |
| `machine_discovery` | It discovers a running machine or manages one's configuration, so a hardware asset in use should be seen by it | `src/ardoq_sync/canonical/exposure_and_assets.py` |
| `drawing` | Its records are drawings of the estate, never matched to it | `src/ardoq_sync/canonical/classification.py`, `src/ardoq_sync/sync/node_quality.py` |
| `work` | Its records are work on the estate, never matched to it | `src/ardoq_sync/canonical/classification.py`, `src/ardoq_sync/sync/node_quality.py` |
| `statement` | Its records are what the sync itself worked out of the estate, such as a scorecard: kept beside the estate, never matched to it and never related to it | `src/ardoq_sync/canonical/classification.py` |

Give a new cloud the `cloud` trait only when its connector reads everything in
that row: each module in it then expects the source's tables and fields, and
"A new public cloud" below lists what else it needs. A
source that reads less takes `runtime` and the other traits that are true of
it. `cmdb_named` and `machine_discovery` hold the same sources today; they are
two facts, read by two modules, and a source may have one without the other.

## A new public cloud

A source with the `cloud` trait is read by every module of that trait's row,
with no other change. The places below are written by hand and need the new
cloud too. The scripts among them are copies the bootstrap keeps because it
runs without the package.

| What | Where |
| --- | --- |
| Its place in the orders of trust | `_CLOUDS` in `src/ardoq_sync/registries.py` |
| Whether it may say where a workload is active | `_DISCOVERY` in `src/ardoq_sync/canonical/site_rotation_views.py` |
| How its tree's levels are classified | `CLASS_RULES` in `src/ardoq_sync/canonical/classification.py`, by its table name |
| The name a messaging report says it by | `_ROLES` in `src/ardoq_sync/messaging/model.py` |
| Its messaging resource types and their roles | `MESSAGING_TYPE_ROWS` in `src/ardoq_sync/messaging/model.py` |
| How its messaging resources are read | Its entry under `sources` in `src/ardoq_sync/messaging/rules.json` |
| How its findings service's words are read | Its provider's entry in `src/ardoq_sync/security_findings/mappings.json`; the file is refused without it |
| Whether its nodes carry a free-form tag map | `TAG_MAPPED_SOURCES` in `src/ardoq_sync/architecture/ardoq_blueprint.py` |
| Whether the product catalogue classifies its nodes | `_PRODUCT_CLASSIFIED` in `src/ardoq_sync/architecture/ardoq_blueprint.py` |
| Whether Terraform's state names its resources | The row of the managed-by-code fields in `src/ardoq_sync/architecture/ardoq_blueprint.py` |
| Its vendor's name | `VENDORS` in `src/ardoq_sync/architecture/technology_products.py` |
| Whether its every resource is an instance of a product | `OPEN_SOURCES` in `src/ardoq_sync/architecture/technology_products.py` |
| Whether its resources are data stores | `DATA_STORE_SOURCES` in `src/ardoq_sync/data_architecture/model.py` |
| The name a data store report says it by | `_STORE_ROLES` in `src/ardoq_sync/data_architecture/model.py` |
| Whether the dashboard charts its share of the CMDB's status | `CMDB_STATUS_CHARTS` in `src/ardoq_sync/cmdb_first/attributes.py` |
| The field that holds a resource's ID | `PROVIDER_ID_FIELDS` in `src/ardoq_sync/architecture/drift.py`; `tests/test_data_quality.py` holds it to the runtime sources too |
| The file its tree is kept in | `PROVIDER_INVENTORY_FILES` in `src/ardoq_sync/architecture/drift.py` |
| How a Kubernetes node names one of its instances | `_INSTANCES` in `src/ardoq_sync/connectors/kubernetes_nodes.py` |
| The resource type of an instance a node runs on | `INSTANCE_TYPES` in `src/ardoq_sync/sync/kubernetes_links.py` |
| How an instance names its managed cluster | `MANAGED_SERVICES` in `src/ardoq_sync/sync/kubernetes_links.py` |
| The source a cluster's provider is read from, for the hosting views | `PROVIDER_SOURCES` in `src/ardoq_sync/canonical/hosting_exposure_sql.py` |
| The type its inventory lists a managed cluster under | `MANAGED_CLUSTER_TYPES` in `src/ardoq_sync/canonical/hosting_exposure_sql.py` |
| How the account of one of its resources is read from the resource's ID | `_SCOPE_SQL` in `src/ardoq_sync/canonical/hosting_exposure_sql.py` |
| Whether its records are running resources an application is hosted on | `runningSources` in `src/ardoq_sync/hosting_exposure/rules.json`, with what its account is called under `accountScopes` |
| Whether the hosting use case reads its workspace | The workspaces of UC-06 in `src/ardoq_sync/architecture/ardoq_use_cases.py` |
| Whether the AI governance use case reads its workspace | The workspaces of UC-13 in `src/ardoq_sync/architecture/ardoq_use_cases.py` |
| Whether a shadow AI candidate in it is broadcast | The shadow AI broadcasts in `src/ardoq_sync/architecture/ardoq_use_cases.py` |
| Whether the dashboard charts what code manages in it | The managed-by-code charts in `src/ardoq_sync/architecture/ardoq_use_cases.py` |
| Whether a rule of the scorecard applies to it by name | Each rule with `appliesTo.sources` in `src/ardoq_sync/architecture/scorecard_rules.json` |
| Whether resiliency evidence is read from it | `_RESILIENCY_PROVIDERS` in `src/ardoq_sync/architecture/product_diagrams.py` |
| The references of the network model the bootstrap asks its workspace for | `_NETWORK_ROLES` in `scripts/_bootstrap_artefacts.py` |
| Whether a deployment may rank it in an order of trust | `SURVIVORSHIP_SOURCES` in `scripts/_bootstrap_validators.py` |
| The section of the parameter file that configures it | `SECTIONS` in `scripts/_bootstrap_fields.py`; Azure is absent, with the reason in the test |
| What its connector needs beside its workspace | `CLOUD_FIELDS` in `scripts/_bootstrap_servicenow_fields.py`; Azure is absent, with the reason in the test |
| Its workspace in the example parameter file | `ardoq.workspaces` in `scripts/platform_parameters.example.json` |
| Where the bootstrap asks which of its logs show connections | `CONNECTION_FIELDS` in `scripts/_bootstrap_servicenow_fields.py` |
| Its section in the example parameter file | the `sources` of `scripts/platform_parameters.example.json`; Azure is absent, with the reason in the test |

`tests/test_source_descriptors.py` holds this table in two ways. It fails,
naming the place, while a source with the `cloud` trait is absent from one of
them; where a cloud is left out on purpose the test gives the reason and
checks the fact of the code the reason rests on, so the reason cannot outlive
it. And it reads every `.py` and `.json` file of `src/ardoq_sync/` and
`scripts/` for a literal that names two or more public clouds, by name or by
the lower-case word that is their role, provider and table name: a tuple, a
list, a set or the keys of a dict or of a JSON object, with the rows written
directly inside it, and a function that compares a value with two of them.
Each literal found is one of the places above or is passed by with a reason
written in the test, so a new list of clouds fails until someone decides
which it is.

The literals passed by are not lists a new cloud belongs in:

| Passed by | Why |
| --- | --- |
| `SOURCES` and `WORKSPACES` in `src/ardoq_sync/source_descriptors.py`, and `WORKSPACES` in `scripts/_bootstrap_fields.py` | The description itself, and the bootstrap's copy of its workspaces, which the test holds equal to it |
| `_LABELS` in `src/ardoq_sync/architecture/cloud_network_catalogue.py` and `src/ardoq_sync/architecture/network_exposure_catalogue.py` | The name a report says each cloud by, paired strictly with the roles built from the trait: the module refuses to load with one too few |
| The other rows of `_ATTRIBUTE_SOURCES` in `src/ardoq_sync/architecture/ardoq_blueprint.py` | Which sources write one field is said field by field; a field, a data element or a review area of two clouds names every cloud, or the test holds the reason |
| `enrichedBy` in `src/ardoq_sync/cmdb_first/data_elements.json` | Which sources also read one data element is said element by element; the loader refuses a source that is not described |
| `sources` of each of `reviewAreas` in `src/ardoq_sync/impact_coverage/rules.json` | Which sources can answer one area of a review is said area by area; the views refuse a source the tables do not know (ADR 0077) |
| `taggedSources` in `src/ardoq_sync/impact_coverage/rules.json` | Whose records are things that run and can carry an application key, VMware and Kubernetes among them, is a judgement of the rules; the views refuse a name the tables do not know (ADR 0077) |
| `sources` in `src/ardoq_sync/data_flows/stated_hosts.json` | The properties in which a cloud states the host name of a resource are said cloud by cloud (ADR 0083, ADR 0087) |
| `SOURCE_EVIDENCE` in `src/ardoq_sync/evidence_records.py` | One row for every source, and a test holds it equal to the description (ADR 0081) |
| `FEATURES` in `src/ardoq_sync/feature_manifest.py` | The clouds whose resources state a region and no location; `tests/test_feature_manifest.py` holds them to what their connectors read |
| `AI_PRODUCTS` in `src/ardoq_sync/architecture/ai_products.py` | One row for each resource type that is an AI product |
| `_DEAD_LETTER_ROLES` in `src/ardoq_sync/messaging/model.py` | The clouds with a kind that can lack a dead-letter target; `tests/test_messaging.py` holds them to the rules file |
| `RESILIENCY_SOURCE_FIELDS` and `observe` in `src/ardoq_sync/architecture/resiliency_evidence.py` | The fields three connectors copy and the reader behind `_RESILIENCY_PROVIDERS`, which is held above |
| `_alias_keys` in `src/ardoq_sync/architecture/drift.py` and `resource_keys` in the same module | Branches for what one provider writes differently |
| The `sources` of `component_names` in `src/ardoq_sync/masking/classification.json` | How each source's names are masked. An absent source takes the default, which masks, but `tests/test_masking_classification.py` fails for a source of the type registry that is not listed, so that the default is a decision (step 5) |
| `PUBLIC_WORDS` in `src/ardoq_sync/masking/names.py` | Words any text may hold, not sources |
| `WORKSPACE_CLOUDS` in `src/ardoq_sync/utils/databricks_auth.py` | The clouds a Databricks workspace runs on, by its host name |
| `SEEDED_SOURCE_IDS` in `src/ardoq_sync/api/service/data.py` | The sample sources the API serves without a warehouse |

Reading the connections a cloud's own logs show is optional, though the
bootstrap's list above has a row for each cloud. Azure, AWS, Google Cloud and OCI have a reader (ADR 0080, ADR 0087), and
another cloud needs one that fills an `ObservedReading`
(`src/ardoq_sync/data_flows/observed.py`) and writes its fields on the records
it could show, and its name under `observingSources` in
`src/ardoq_sync/data_flows/rules.json` with the `stateField`
`observed_connection_status`. The data flow views need no change. The Kubernetes source fills the same fields from
Datadog's traces (ADR 0089). A cloud whose
inventory states the host name of its resources gets those properties in
`src/ardoq_sync/data_flows/stated_hosts.json`, and its connector keeps the names
through `src/ardoq_sync/data_flows/stated_hosts.py`; a call to one then ends at
its record.

## The decisions that stay written by hand

These are judgements about a source, not lists of sources, so nothing builds
them. Each names sources by hand, and the test fails if one names a source,
a workspace or a provider that is not described. Add the new source to those
that apply to it:

| Decision | Where |
| --- | --- |
| Whose value wins for each attribute, most trusted first | `src/ardoq_sync/registries.py` |
| Whether its records are a reference library and no part of the estate | `src/ardoq_sync/canonical/classification.py` |
| Whether it may say where a workload is active | `src/ardoq_sync/canonical/site_rotation_views.py` |
| Whether its resources are expected to carry a dog-tag | `src/ardoq_sync/sync/node_quality.py` |
| Whether its nodes carry a free-form tag map | `src/ardoq_sync/architecture/ardoq_blueprint.py` |
| Whether its every resource is an instance of a product, or none of its records is one | `src/ardoq_sync/architecture/technology_products.py` |
| Whether it says what runs, for a design to be bound to | `src/ardoq_sync/sync/design_workspace.py` |
| Whether its resources are data stores | `src/ardoq_sync/data_architecture/model.py` |
| Whether resiliency evidence is read from it | `src/ardoq_sync/architecture/product_diagrams.py` |
| Whether Terraform's state names its resources, and each other field Ardoq shows for it | `src/ardoq_sync/architecture/ardoq_blueprint.py` |
| Whether the dashboard charts its share of the CMDB's status | `src/ardoq_sync/cmdb_first/attributes.py` |
| Whether a rule of the scorecard applies to it by name | `src/ardoq_sync/architecture/scorecard_rules.json` |

A feature behind a flag that gives nodes new fields names them in its row of
`src/ardoq_sync/feature_manifest.py`. While the flag is off the sync then
neither writes nor empties those fields, so a field of the same name that a
workspace keeps by hand is left alone (`tests/test_default_registries.py`).

## The sources today

This table is written from `SOURCES` by `python -m ardoq_sync.doc_tables`.
`-` marks a source that rides with another source's connector: it has no API
entry and no flag of its own. "Canonical tables" says whether the canonical
model keeps tables for the source, and "Push stage" when its tree is pushed
(see "Adding a step").

<!-- generated:sources by python -m ardoq_sync.doc_tables -->
| Source | API id | Flag | Workspace | Canonical tables | Provider | Traits | Push stage |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `Azure` | `azure` | `connector.azure.enabled` | `azure` | yes | `azure` | cloud, runtime, cmdb_named, machine_discovery | estate |
| `AWS` | `aws` | `connector.aws.enabled` | `aws` | yes | `aws` | cloud, runtime, cmdb_named, machine_discovery | estate |
| `GCP` | `gcp` | `connector.gcp.enabled` | `gcp` | yes | `gcp` | cloud, runtime, cmdb_named, machine_discovery | estate |
| `OCI` | `oci` | `connector.oci.enabled` | `oci` | yes | `oci` | cloud, runtime, cmdb_named, machine_discovery | estate |
| `VMware` | `vmware` | `connector.vmware.enabled` | `vmware` | yes | `vmware` | runtime, cmdb_named, machine_discovery | estate |
| `GitHub` | `github` | `connector.github.enabled` | `github` | yes | - | - | estate |
| `Entrio` | `entrio` | `connector.entrio.enabled` | `default` | yes | - | - | estate |
| `Collibra` | `collibra` | `connector.collibra.enabled` | `collibra` | yes | - | - | estate |
| `IriusRisk` | `iriusrisk` | `connector.iriusrisk.enabled` | `iriusrisk` | yes | - | - | estate |
| `IriusRiskLibrary` | - | - | `iriusrisk` | yes | - | - | estate |
| `Ansible` | `ansible` | `connector.ansible.enabled` | `ansible` | yes | `ansible` | cmdb_named, machine_discovery | estate |
| `IBM_ACE` | `ibm_ace` | `connector.ibm_ace.enabled` | `ace` | yes | - | - | estate |
| `IBM_B2BI` | `ibm_b2bi` | `connector.b2bi.enabled` | `b2bi` | yes | - | - | estate |
| `ServiceNow` | `servicenow` | `connector.servicenow.enabled` | `servicenow` | yes | - | - | cmdb |
| `Lucidchart` | `lucidchart` | `connector.lucidchart.enabled` | `lucidchart` | yes | - | drawing | designs |
| `Databricks` | `databricks` | `connector.databricks.enabled` | `databricks` | yes | - | - | estate |
| `Kubernetes` | `kubernetes` | `connector.kubernetes.enabled` | `kubernetes` | yes | - | - | after_estate |
| `ProductReference` | `product_reference` | `connector.product_reference.enabled` | `product_reference` | no | - | - | products |
| `ArchitectureScorecard` | `architecture_scorecard` | `connector.architecture_scorecard.enabled` | `architecture_scorecard` | yes | - | statement | scorecards |
| `TerraformCloud` | `terraform_cloud` | `connector.terraform_cloud.enabled` | `terraform_cloud` | yes | - | - | code |
| `EntraID` | `entra_id` | `connector.entra_id.enabled` | `identity` | yes | - | - | estate |
| `AwsIam` | `aws_iam` | `connector.aws_iam.enabled` | `identity` | yes | - | - | after_estate |
| `GCPIdentity` | `gcp_identity` | `connector.gcp_identity.enabled` | `identity` | yes | - | - | after_estate |
| `OCIIdentity` | `oci_identity` | `connector.oci_identity.enabled` | `identity` | yes | - | - | after_estate |
| `Jira` | `jira` | `connector.jira.enabled` | `jira` | yes | - | work | estate |
| `ArchitectureAsCode` | `architecture_as_code` | `connector.architecture_as_code.enabled` | `architecture` | yes | - | - | architecture |
<!-- /generated:sources -->

## The workspaces today

This table is written from `WORKSPACES` by the same command. A workspace that
falls back sends its sources to the default workspace while
its own setting is empty; the others have no workspace until theirs is set.
Threat intelligence is added to the trees of the workspaces marked for it.

<!-- generated:workspaces by python -m ardoq_sync.doc_tables -->
| Workspace | Setting | Name in Ardoq | Falls back to default | Threat intelligence |
| --- | --- | --- | --- | --- |
| `default` | `ARDOQ_WORKSPACE_ID` | Application Portfolio | no | no |
| `architecture` | `ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID` | Architecture | yes | yes |
| `azure` | `AZURE_ARDOQ_WORKSPACE_ID` | Azure | no | no |
| `aws` | `AWS_ARDOQ_WORKSPACE_ID` | AWS | no | no |
| `gcp` | `GCP_ARDOQ_WORKSPACE_ID` | GCP | no | no |
| `oci` | `OCI_ARDOQ_WORKSPACE_ID` | OCI | no | no |
| `vmware` | `VMWARE_ARDOQ_WORKSPACE_ID` | VMware | no | no |
| `github` | `GITHUB_ARDOQ_WORKSPACE_ID` | GitHub | no | yes |
| `collibra` | `COLLIBRA_ARDOQ_WORKSPACE_ID` | Data Governance | no | no |
| `ace` | `ACE_ARDOQ_WORKSPACE_ID` | Integration | no | no |
| `b2bi` | `B2BI_ARDOQ_WORKSPACE_ID` | B2B Integration | no | no |
| `ansible` | `ANSIBLE_ARDOQ_WORKSPACE_ID` | Automation | no | no |
| `iriusrisk` | `IRIUSRISK_ARDOQ_WORKSPACE_ID` | Threat Models | yes | no |
| `servicenow` | `SERVICENOW_ARDOQ_WORKSPACE_ID` | ServiceNow CMDB | no | yes |
| `lucidchart` | `LUCIDCHART_ARDOQ_WORKSPACE_ID` | Diagrams | yes | no |
| `jira` | `JIRA_ARDOQ_WORKSPACE_ID` | Delivery | no | no |
| `databricks` | `DATABRICKS_ARDOQ_WORKSPACE_ID` | Databricks | no | no |
| `kubernetes` | `KUBERNETES_ARDOQ_WORKSPACE_ID` | Kubernetes | no | no |
| `terraform_cloud` | `TERRAFORM_CLOUD_ARDOQ_WORKSPACE_ID` | Infrastructure as Code | no | no |
| `identity` | `IDENTITY_ARDOQ_WORKSPACE_ID` | Identity and Access | no | no |
| `product_reference` | `PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID` | Product Reference Architectures | no | no |
| `architecture_scorecard` | `ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID` | Architecture Scorecards | no | no |
<!-- /generated:workspaces -->
