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

`tests/test_source_descriptors.py` checks the places that are still written by
hand. Describe the source first, run that test, and it names each place that is
missing:

```bash
pytest tests/test_source_descriptors.py
```

## The steps

1. **Describe it.** Add one `Source` line to `SOURCES` in
   `src/ardoq_sync/source_descriptors.py`: the name the connector publishes
   under, the workspace it pushes to, its API identifier, display name, kind and
   flag. If it has an Ardoq workspace of its own, add one `Workspace` line to
   `WORKSPACES` too. The module refuses to load when the two tables contradict
   each other, and says which line is wrong.
2. **Name its flag.** Add `FF_CONNECTOR_<NAME>` to
   `src/ardoq_sync/utils/feature_flags.py`, with the flag key the description
   gives. A new connector is off until its flag is switched on.
3. **Give it settings.** Add a `<name>_ardoq_workspace_id` field, and the
   source's own settings, to `src/ardoq_sync/engine_settings.py`. A credential is
   read at run time through the settings; it is never written into a file.
   Document each setting and the flag in `docs/ardoq_sync_config_management.md`.
4. **Write the connector.** Add `src/ardoq_sync/connectors/<name>.py` with a
   subclass of `SourceConnector` (`src/ardoq_sync/connectors/base.py`). It is
   found by itself (`src/ardoq_sync/sync/connector_discovery.py`); there is no
   list of connectors to add it to. Requests go through
   `create_session_with_retries()` or `PerThreadSession`, to a URL that passed
   `validate_url()`.
5. **Map its types.** Add its record types to the type registry in
   `src/ardoq_sync/default_registries.py`, so each becomes an Ardoq component
   type.
6. **Let the bootstrap ask for it.** Add its workspace row to `WORKSPACES` in
   `scripts/_bootstrap_fields.py` and its parameters to
   `scripts/platform_parameters.example.json`. The bootstrap runs without the
   package installed, so it keeps a copy of the row; the test holds the copy to
   the description.
7. **Test it.** Add `tests/test_connector_<name>.py` against a fake of the
   source's API, and list it in `docs/testing.md`. Say there whether the
   connector has been run against a live system.
8. **Document it.** Add its row to `docs/ardoq_sync_capabilities.md` and an
   entry to `CHANGELOG.md`.

## A feature behind a flag of its own

A source, or a part of one, that writes fields only while a feature flag is on
names that flag in these places as well. They are kept by hand today:

| What | Where |
| --- | --- |
| The flag, off by default | `src/ardoq_sync/utils/feature_flags.py`; when it does nothing unless another flag is on too, also a row of `FLAG_NEEDS` there |
| The attributes only that flag writes, so the sync leaves them alone while it is off | One row of `GATED_DEFAULTS` in `src/ardoq_sync/sync/gated_defaults.py` |
| The product: the fields and types Ardoq is asked for while the flag is on | `PRODUCT_ATTRIBUTES` and `PRODUCT_TYPE_KEYS` in `src/ardoq_sync/default_registries.py`, and its flag in `PRODUCT_FLAGS` in `src/ardoq_sync/sync/ardoq_readiness.py` |
| The product's name, for a bootstrap that runs without the package | The pattern and the count beside it in `scripts/_bootstrap_fields.py` |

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

## The decisions that stay written by hand

These are judgements about a source, not lists of sources, so nothing builds
them. Each names sources by hand, and the test fails if one names a source
that is not described. Add the new source to those that apply to it:

| Decision | Where |
| --- | --- |
| Whose value wins for each attribute, most trusted first | `src/ardoq_sync/registries.py` |
| Whether its records are part of the estate, drawings of it or work on it | `src/ardoq_sync/canonical/classification.py` |
| Whether it may say where a workload is active | `src/ardoq_sync/canonical/site_rotation_views.py` |
| Whether its resources are expected to carry a dog-tag | `src/ardoq_sync/sync/node_quality.py` |
| Whether its nodes carry a free-form tag map | `src/ardoq_sync/architecture/ardoq_blueprint.py` |

A feature behind a flag that gives nodes new fields adds one more row by
hand, in `src/ardoq_sync/sync/gated_defaults.py`: its flag and the attributes
only it writes. While the flag is off the sync then neither writes nor empties
those fields, so a field of the same name that a workspace keeps by hand is
left alone (`tests/test_default_registries.py`).

## The sources today

`-` marks a source that rides with another source's connector: it has no API
entry and no flag of its own. The last column says whether the canonical model
keeps tables for it.

| Source | API id | Flag | Workspace | Canonical tables |
| --- | --- | --- | --- | --- |
| `Azure` | `azure` | `connector.azure.enabled` | `azure` | yes |
| `AWS` | `aws` | `connector.aws.enabled` | `aws` | yes |
| `GCP` | `gcp` | `connector.gcp.enabled` | `gcp` | yes |
| `OCI` | `oci` | `connector.oci.enabled` | `oci` | yes |
| `VMware` | `vmware` | `connector.vmware.enabled` | `vmware` | yes |
| `GitHub` | `github` | `connector.github.enabled` | `github` | yes |
| `Entrio` | `entrio` | `connector.entrio.enabled` | `default` | yes |
| `Collibra` | `collibra` | `connector.collibra.enabled` | `collibra` | yes |
| `IriusRisk` | `iriusrisk` | `connector.iriusrisk.enabled` | `iriusrisk` | yes |
| `IriusRiskLibrary` | - | - | `iriusrisk` | yes |
| `Ansible` | `ansible` | `connector.ansible.enabled` | `ansible` | yes |
| `IBM_ACE` | `ibm_ace` | `connector.ibm_ace.enabled` | `ace` | yes |
| `IBM_B2BI` | `ibm_b2bi` | `connector.b2bi.enabled` | `b2bi` | yes |
| `ServiceNow` | `servicenow` | `connector.servicenow.enabled` | `servicenow` | yes |
| `Lucidchart` | `lucidchart` | `connector.lucidchart.enabled` | `lucidchart` | yes |
| `Databricks` | `databricks` | `connector.databricks.enabled` | `databricks` | yes |
| `Kubernetes` | `kubernetes` | `connector.kubernetes.enabled` | `kubernetes` | yes |
| `ProductReference` | `product_reference` | `connector.product_reference.enabled` | `product_reference` | no |
| `ArchitectureScorecard` | `architecture_scorecard` | `connector.architecture_scorecard.enabled` | `architecture_scorecard` | no |
| `TerraformCloud` | `terraform_cloud` | `connector.terraform_cloud.enabled` | `terraform_cloud` | yes |
| `EntraID` | `entra_id` | `connector.entra_id.enabled` | `identity` | yes |
| `AwsIam` | `aws_iam` | `connector.aws_iam.enabled` | `identity` | yes |
| `GCPIdentity` | `gcp_identity` | `connector.gcp_identity.enabled` | `identity` | yes |
| `OCIIdentity` | `oci_identity` | `connector.oci_identity.enabled` | `identity` | yes |
| `Jira` | `jira` | `connector.jira.enabled` | `jira` | yes |
| `ArchitectureAsCode` | `architecture_as_code` | `connector.architecture_as_code.enabled` | `architecture` | yes |

## The workspaces today

A workspace that falls back sends its sources to the default workspace while
its own setting is empty; the others have no workspace until theirs is set.
Threat intelligence is added to the trees of the workspaces marked for it.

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
