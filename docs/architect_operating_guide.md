# Architect Operating and Modeling Guide

How Enterprise, Solution, Infrastructure and Data Architects model in Ardoq,
Git and the source systems so that the 22 synced Ardoq workspaces stay
evergreen, and how the same estate becomes governed answers for the
Architecture Review Board (ARB) and the C-suite.

> **How to read this guide.** Every statement about what `ardoq-sync` does is
> taken from the code on `main` and names the file that does it. Ardoq product
> behaviour (Scenarios, permissions, Surveys and Broadcasts) is configured in
> Ardoq, outside this repository; where a practice depends on it, the guide says
> so, and an Ardoq administrator should confirm it in your organisation before
> you rely on it.

## Contents

1. [Purpose, operating system overview and role-based navigation](#1-purpose-operating-system-overview-and-role-based-navigation)
2. [Keeping Ardoq mainline evergreen as sources change](#2-keeping-ardoq-mainline-evergreen-as-sources-change)
3. [Workspace ownership, CSDM 5.0, survivorship and metamodel matrix](#3-workspace-ownership-csdm-50-survivorship-and-metamodel-matrix)
4. [Discipline-by-discipline architect playbooks](#4-discipline-by-discipline-architect-playbooks)
5. [C-suite architectural insights playbook](#5-c-suite-architectural-insights-playbook)
6. [Architecture Review Board operating model and pre-flight checklist](#6-architecture-review-board-operating-model-and-pre-flight-checklist)
7. [End-to-end worked walkthrough and cheat sheet](#7-end-to-end-worked-walkthrough-and-cheat-sheet)
8. [Reference: commands, settings and flags](#8-reference-commands-settings-and-flags)

---

## 1. Purpose, Operating System Overview and Role-Based Navigation

### 1.1 One operating system, many sources

Architecture here is not a set of diagrams someone keeps up to date. It is one
loop that reads the estate as it is, compares it with what was designed, and
tells each owner what to fix at the source. Each part has one job:

| Part | Its job in the loop | Where it is implemented |
|---|---|---|
| `ardoq-sync` | Reads every enabled source, whole or not at all ([ADR 0016](adr/0016-fail-a-source-on-a-truncated-read.md)), and pushes each source's tree into its Ardoq workspace in every environment, every six hours | `src/ardoq_sync/sync/manager.py` |
| Ardoq, 22 workspaces in each of 4 environments | The navigable model architects, owners and the ARB use every day | `scripts/_bootstrap_fields.py` |
| Git-authored Architecture-as-Code | The declared and target architecture: a modular C4 repository (`01-context/` to `10-standards/`, `policies/`) or a FINOS CALM document or bundle ([ADR 0029](adr/0029-finos-calm-decorators-and-ccc-alignment.md)), checked by policy gates on every pull request | `src/ardoq_sync/connectors/architecture_as_code.py`, [Architecture-as-Code](architecture_as_code.md) |
| ServiceNow CMDB in CSDM 5.0 | The portfolio of record: Business Applications (`APMnnnnn`), Technology Product Models (`TRMPnnnnn`), services and offerings, and the CIs ServiceNow Discovery finds | `src/ardoq_sync/connectors/servicenow.py`, `src/ardoq_sync/csdm.py` |
| The dog-tag | The one key every source shares: the `APMnnnnn` a resource belongs to and the `TRMPnnnnn` it is built on | `src/ardoq_sync/utils/dog_tag.py` |
| Apptio and Cloudability TBM | IT spend on the TBM taxonomy, fed through a ServiceNow cost table and allocated to the entities that own it | `src/ardoq_sync/canonical/finops.py` |
| Collibra | Data domains, data sets, systems, `Flows To` lineage and the most authoritative data sensitivity | `src/ardoq_sync/connectors/collibra.py` |
| Lucidchart | What architects draw: every document the integration's key can read, its pages, groups and shapes, and the lines between them; and the generated C4 views as Standard Import packages ([ADR 0026](adr/0026-lucidchart-connector-and-standard-import-diagrams.md)) | `src/ardoq_sync/connectors/lucidchart.py`, `src/ardoq_sync/architecture/lucid_import.py` |
| Jira | The delivery work in flight: every project of one Jira Cloud site and its epics, each tied to the application its labels name ([ADR 0034](adr/0034-jira-connector.md)) | `src/ardoq_sync/connectors/jira.py` |
| Databricks | How a data platform is laid out: one workspace's Unity Catalog catalogs and schemas with their table and view counts, and its SQL warehouses, clusters, jobs, pipelines and serving endpoints ([ADR 0035](adr/0035-databricks-on-any-cloud.md)) | `src/ardoq_sync/connectors/databricks.py` |
| Kubernetes | What runs inside a cluster of any flavour (AKS, EKS, GKE, OKE, K3s, RKE2 or plain Kubernetes): its namespaces and their Deployments, StatefulSets, DaemonSets, CronJobs, Services and Ingresses, with which Service fronts which workload ([ADR 0036](adr/0036-kubernetes-applications-as-a-source.md)) | `src/ardoq_sync/connectors/kubernetes.py` |
| HCP Terraform | Which infrastructure is managed as code: each organisation's projects, workspaces and registry modules, and the resources each workspace manages, read from a mapping file with no connector of its own ([ADR 0041](adr/0041-sources-declared-in-a-mapping-file.md)) | `src/ardoq_sync/declared_sources/terraform_cloud.json` |
| Microsoft Entra ID | What applications sign in as: a tenant's app registrations, service principals and managed identities, with who owns each, when its credentials lapse, what it may do, which Conditional Access policy for workload identities covers it and the Azure resource a managed identity belongs to. Metadata only: no secret, hint or address is kept ([ADR 0047](adr/0047-entra-id-identity-and-access-as-metadata.md)) | `src/ardoq_sync/connectors/entra.py` |
| AWS IAM | What workloads and people sign in to an AWS account as: its roles, users and root user, with who answers for each, how its access keys and console password stand, what its policies allow, who may assume a role and which workloads run as it. Metadata only: no secret, access key ID or external ID is kept ([ADR 0054](adr/0054-aws-iam-identities-beside-entra-id.md)) | `src/ardoq_sync/connectors/aws_iam.py` |
| Google Cloud identity | What workloads in a Google Cloud project run as: its service accounts and their user-managed keys, with the application each belongs to, the age and expiry of its keys, what it may do in the project and above it, who may act as it and which resources run as it. Metadata only: no key material is read and no person's address is kept ([ADR 0055](adr/0055-google-cloud-identity-from-cloud-asset-inventory.md)) | `src/ardoq_sync/connectors/gcp_identity.py` |
| Product reference | What each technology product in the inventory is used for: how many instances there are and where, the applications that use it, the products it connects to and, for a product the reference library describes, which of its capabilities the estate has switched on ([ADR 0037](adr/0037-product-reference-architectures-from-the-inventory.md)) | `src/ardoq_sync/connectors/product_reference.py` |
| Architecture scorecards | How each application scores against the five pillars of the Azure Well-Architected Framework and the cyber resiliency objectives of NIST SP 800-160 Vol. 2, from the fields its resources already carry: a score for each pillar and objective, what could not be assessed, and each rule it fails with what to change ([ADR 0050](adr/0050-architecture-scorecards-from-one-rules-file.md)) | `src/ardoq_sync/connectors/architecture_scorecard.py`, `src/ardoq_sync/architecture/scorecard_rules.json` |
| IriusRisk, GTI and Sentinel | Design-time threat models, and the vulnerabilities and techniques being exploited now | `src/ardoq_sync/connectors/iriusrisk.py`, `src/ardoq_sync/intel/enricher.py` |
| Unity Catalog Gold and Databricks Genie | One canonical entity per real-world element across sources, governed metric views and four persona Genie spaces | `src/ardoq_sync/canonical/`, `src/ardoq_sync/canonical/genie_ontology.py` |

The dog-tag is a tag, label, topic, host variable or field whose value names the
`APMnnnnn` Business Application and `TRMPnnnnn` Technology Product a resource
belongs to. A key is `APM` or `TRMP` followed by five or more digits, read
without regard to case and upper-cased (`APM_PATTERN`, `TRMP_PATTERN`). A value
may hold several keys separated by commas, semicolons, bars, spaces or the
double underscore GCP labels need; the key may be named `dog-tag`, `dog_tag`,
`dogtag`, `dog-tag-apm`, `dog-tag-trmp`, `dog_tag_apm`, `dog_tag_trmp` or
`u_dog_tag` (`DOG_TAG_SOURCE_KEYS`), and a GitHub topic carries it as
`dog-tag-apm00421`. A malformed token is kept as `dog_tag_invalid`, never
dropped, so data quality reports it ([ADR 0022](adr/0022-servicenow-cmdb-dog-tag-and-csdm-alignment.md)).

### 1.2 The closed loop

```mermaid
flowchart LR
    subgraph SRC["Source systems"]
        SN["ServiceNow CMDB<br/>APMnnnnn, TRMPnnnnn<br/>CSDM 5.0, TBM cost rows"]
        RUN["Azure, AWS, GCP, OCI<br/>VMware vSphere, Ansible AWX"]
        GIT["Git C4 repository<br/>01-context/ to 10-standards/, policies/"]
        GOV["Collibra, IriusRisk<br/>GTI, Sentinel"]
        DLV["GitHub, IBM ACE<br/>IBM B2Bi, Entrio"]
    end
    SRC --> SYNC["ardoq-sync<br/>00, 06, 12, 18 UTC"]
    SYNC --> PROD["Ardoq PROD<br/>priority 4"]
    PROD -->|"only after PROD succeeds"| LOWER["Ardoq UAT 3, QA 2, DEV 1"]
    SYNC --> UC["Unity Catalog Gold<br/>metric views, Genie spaces"]
    PROD --> ARCH["Architects<br/>EA, SA, IA, DA"]
    UC --> ARCH
    ARCH --> ARB["ARB and C-suite"]
    ARB -->|"approved design as a pull request"| GIT
    ARB -->|"portfolio and dog-tag remediation"| SN
    ARCH -->|"dog-tags in Terraform, Ansible, tags"| RUN
```

Nothing in the loop is edited in two places. A fact is changed where it
originates (a source system or Git), the next sync carries it into every Ardoq
environment and the canonical model, and the ARB and the C-suite read the
result rather than a copy someone maintains.

### 1.3 Quick navigation by role

| You are | Read first | Then |
|---|---|---|
| Enterprise Architect (EA) | [2.2 What happens when](#22-what-happens-when-the-exact-matrix) and [4.1](#41-enterprise-architects-ea) | [3.4 Survivorship](#34-canonical-survivorship-who-wins-each-attribute), [5.7 CFO](#57-cfo-and-vp-finops-ea-and-ia) |
| Solution Architect (SA) | [2.4 Safe modeling patterns](#24-the-three-safe-modeling-patterns-and-the-closed-loop-convergence-workflow) and [4.2](#42-solution-architects-sa) | [6. ARB](#6-architecture-review-board-operating-model-and-pre-flight-checklist), [7. Walkthrough](#7-end-to-end-worked-walkthrough-and-cheat-sheet) |
| Infrastructure and Cloud Architect (IA) | [4.3](#43-infrastructure-and-cloud-architects-ia) | [2.3 Guardrail 4](#guardrail-4-automated-rogue-component-and-drift-monitoring), [5.4 CTO](#54-cto-sa-and-ia) |
| Data Architect (DA) | [4.4](#44-data-architects-da) | [3.5 Identity](#35-identity-when-records-become-one-entity), [5.6 CDO](#56-cdo-da) |
| ARB chair or member | [6. ARB operating model](#6-architecture-review-board-operating-model-and-pre-flight-checklist) | [2.2](#22-what-happens-when-the-exact-matrix), [5.2 Genie](#52-genie-spaces-and-their-guardrails) |
| Product Owner (PO) or Business Owner (BO) | [5.8 Product Owners and Business Owners](#58-product-owners-and-business-owners) | [5.2 Genie](#52-genie-spaces-and-their-guardrails), [6.2 Pre-ARB checklist](#62-mandatory-pre-arb-automated-checklist) |
| Ardoq administrator | [2.3 Guardrails](#23-keeping-ardoq-clean-when-architects-do-not-always-follow-directions) | [3.2 Metamodels](#32-csdm-50-classes-and-workspace-metamodels), [Runbook 17](ardoq_sync_runbooks.md#runbook-17-orphaned-components-and-deletion-records) |
| Executive sponsor | [5. C-suite playbook](#5-c-suite-architectural-insights-playbook) | [1.2 The closed loop](#12-the-closed-loop) |

---

## 2. Keeping Ardoq Mainline Evergreen as Sources Change

This is the section every architect must know. The sync owns the 22
workspaces it writes; knowing exactly what it overwrites, preserves, re-creates
and deletes is what keeps your work from being lost and the model from rotting.

### 2.1 How the 6-hour sync reconciles mainline

**Schedule.** The Databricks sync job runs `--operation scheduled` at 00, 06,
12 and 18 UTC (`quartz_cron_expression = "0 0 0,6,12,18 * * ?"` in
`infra/terraform/databricks.tf`), one run at a time, with requests from the
control-plane API queued behind it. Each scheduled cycle backs up every
workspace first and then syncs every enabled source (`run_scheduled` in
`src/ardoq_sync/main.py`); a failed backup is logged and does not stop the sync.

**Promotion order.** `ArdoqMultiClient` (`src/ardoq_sync/sync/multi_client.py`)
holds one client per configured environment, highest priority first:

| Environment | Priority | Role | When it is pushed | If it fails |
|---|---|---|---|---|
| PROD | 4 | Primary, authoritative | First and alone | The run fails (`FATAL: Primary sync to PROD failed`) |
| UAT | 3 | Secondary | Only after PROD succeeded, in parallel with the other secondaries | Tried 3 times (`SECONDARY_SYNC_ATTEMPTS`), then `DRIFT ALERT` and `drifted` in `v_environments`; the run carries on |
| QA | 2 | Secondary | As UAT | As UAT |
| DEV | 1 | Secondary | As UAT | As UAT |

The priorities come from `ENVIRONMENT_PRIORITIES` (`production=4`, `uat=3`,
`qa=2`, `development=1`) in `scripts/_bootstrap_validators.py`, which
`scripts/_bootstrap_fields.py` uses to name each environment's settings. The
model aligner reads existing components from PROD only, so orphans are found in
PROD and deleted by name in every environment; each environment validates a push
against its own workspace metamodel and resolves links against its own
component IDs.

**Workspace routing.** Each Ardoq organisation generates its own workspace IDs.
The sync always speaks of a workspace by its configured ID (for example
`ARDOQ_WORKSPACE_ID`), and each environment's client resolves it to that
environment's own ID, `<NAMED_VALUE>_<priority>` (for example
`SERVICENOW_ARDOQ_WORKSPACE_ID_3` in UAT), when one is set
([ADR 0018](adr/0018-ardoq-environments-own-workspace-ids-and-published-governance-data.md)).

**Field checks.** Before each push, each environment's client reads the
workspace context (`GET /api/v2/workspaces/{id}/context`) once per run
(`fetch_workspace_fields` in `src/ardoq_sync/sync/client.py`, parsed by
`src/ardoq_sync/field_model.py`): which custom fields each component type
may carry, and which of them are calculated or read-only. When it cannot be read,
fields are sent unchecked, nothing is emptied, and the built-in default
`ATTRIBUTE_REGISTRY` entries are held back until a workspace model confirms them.
A field only a built-in default maps to is emptied only on the components of a
source that carries it, so a `Location` or `Vendor` kept by hand on another
component stays as it is. An AWS resource states a location only while
`feature.site_rotation_attestation.enabled` is on, so with that flag off a
`Location` kept by hand on an AWS component stays too. A cloud, VMware or Ansible resource carries its tags:
a tag named for a portfolio or cost key (`business_unit`, `department`,
`environment`, `application_criticality`, `data_sensitivity`, `cost_center`
or a TBM placement) fills its field and empties it when the tag is removed; a
tag named for another key fills its field but never empties it (ADR 0031).

**Component identity.** Every component is an Ardoq Batch API v2 upsert matched
on `{"rootWorkspace": workspace_id, "name": node.name}`
(`ArdoqModelMapper._build_component_op` in `src/ardoq_sync/sync/mapper.py`).
Before the push, nodes of one tree that share a name are renamed to
`<name> (<parent's name>)`, with a short digest when that is still not unique
(`qualify_duplicate_names`). The name is therefore the identity: rename
something at its source and Ardoq gets a new component. A name that changes
only because a namesake was added or removed is the exception: the sync
remembers what the last push called each node and renames the component in
place, so it keeps its `_id`, its references and what you added to it. That
holds in production, or in whichever environment the run reads, and in the
primary; in a lower environment that is neither, a namesake still replaces
the component and what was added to it there ages out with it (ADR 0069).

**Provenance.** Every synced component's `description` ends with the line
`Source: <source> | Type: <resource_type>`. `owner_of(description)` in
`src/ardoq_sync/sync/client.py` reads the last such line to decide which source
owns a component. Everything about orphan deletion follows from that one line.

**What one push writes on each component.** Ardoq's own keys sit in the body;
every field goes in its `customFields` object, as Ardoq's Batch API takes custom
fields ([ADR 0024](adr/0024-ardoq-custom-fields-checked-against-the-workspace-model.md)):

| Field | Written | Note |
|---|---|---|
| `name` | Always | The match key |
| `typeId` | Always | From `TYPE_REGISTRY`, validated against the live workspace metamodel |
| `description` | Always | The source description plus the provenance line |
| `parent` | When the node's parent is in the same tree | The `Contains` reference is upserted with it |
| Every `ATTRIBUTE_REGISTRY` field the source has a value for | Where the component's type holds the field in the workspace model | A field the type lacks, or holds calculated or read-only, is left out and named in a warning |
| A sync-owned field the source no longer supplies | Sent empty (null) where the type holds it | Behind `feature.clear_unsourced_fields.enabled` (default on); only when the workspace context could be read |
| `Survey_Owner_Email` | When `Owner`, `OwnerEmail` or `tags.Owner` is a valid e-mail address; emptied when none is | |
| `Merged_From`, `Merged_Value_Sources` | Where the component stands for the records of several sources | Every source it stands for, its own included, and the source of each value the merged record gave; only with `feature.merged_record.enabled` on ([ADR 0086](adr/0086-one-component-for-each-real-thing.md)) |
| `Inherent_Risk_Score`, `Residual_Risk_Score` | Always | 3, 2 or 1 from `Application_Criticality` and `Data_Sensitivity`; the residual score is a baseline an Ardoq calculated field may override |
| `RESERVED_PAYLOAD_KEYS` (`rootWorkspace`, `typeId`, `name`, `description`, `parent`) | Never from a registry | A registry entry that names one is dropped with a warning |
| `SURVEY_ANSWER_FIELDS` (`Business_Criticality`, `Data_Classification`, `DR_Plan_Verified`, `Architecture_Notes`) | Never | Stripped even when a registry maps onto them |

**References.** The tree push upserts the references a tree declares
(`Contains` for parents, `Connects` for connections, typed relationships and
`ConformsTo` for pattern bindings), matched on source, target and type. It never
deletes a reference. Only the cross-workspace link reconcilers delete
references, and only of their own dedicated numeric types
([2.2, case 7](#case-7-an-architect-draws-a-manual-reference-and-merges-it-to-mainline)).

### 2.2 What happens when: the exact matrix

`ardoq-sync` writes only the configured mainline workspace IDs of
`WORKSPACES` (`scripts/_bootstrap_fields.py`) and their per-environment routes;
it never reads or writes an Ardoq Scenario. What it does to mainline is decided
by the upsert key, the provenance line, `SURVEY_ANSWER_FIELDS` and the link
reconcilers. The defaults assumed below are `feature.model_aligner.enabled` and
`feature.aligner_orphan_deletion.enabled` on (both default on).

| # | Situation | Result on the next sync | Mechanism |
|---|---|---|---|
| 1 | Modeling inside an open, unmerged Ardoq Scenario | **Never touched or overwritten** | The sync addresses only mainline workspace IDs |
| 2 | Editing a mapped field, `typeId`, `parent` or `description` of a synced component (same `name`) and merging it to mainline | **Overwritten** back to the source's values, or **emptied** where the source supplies none | Upsert on `(rootWorkspace, name)` rewrites every field the sync owns |
| 3 | Updating `SURVEY_ANSWER_FIELDS` or an unmapped custom field of a synced component | **Preserved** | The mapper strips survey fields; the upsert omits unmapped fields |
| 4 | Deleting a synced component or a managed cross-workspace reference and merging it to mainline | **Re-created** | The tree is re-upserted; the link reconcilers re-create declared links |
| 5 | Renaming a synced component and merging it to mainline | **A duplicate for 7 days, then the renamed copy is deleted** | The original name is re-created; the renamed copy is an orphan of its source (`GC_STALE_DAYS_LIMIT = 7`) |
| 6 | Creating a brand-new component by hand in a synced workspace (no provenance line) | **Neither overwritten nor deleted**; it lingers | `owner_of` returns `None`, so `_remove_own_orphans` never deletes it |
| 7 | Drawing a manual reference and merging it to mainline | **Deleted** if it uses one of the 7 managed numeric reference types and the conditions below hold; **kept** otherwise | `CrossWorkspaceLinkReconciler` makes each managed type equal what the sources declare |

#### Case 1: modeling inside an open Ardoq Scenario (unmerged)

- **Result:** never touched or overwritten by `ardoq-sync`.
- **Why:** every operation the sync sends names a configured mainline workspace
  ID from `WORKSPACES`, resolved per environment; reads go to the same IDs. A
  Scenario is Ardoq's own branch of the model, so its edits stay out of what the
  sync reads and writes until someone merges them.
- **Operational note:** mainline keeps changing every six hours while your
  Scenario stays as you left it. Before the ARB compares the two, bring the
  Scenario up to date with Ardoq's own scenario tools (Ardoq behaviour; confirm
  in your organisation).

#### Case 2: editing mapped fields, `typeId`, `parent` or `description` of a synced component and merging it

- **Result:** overwritten on the next sync, back to the source's values.
- **Why:** `ArdoqModelMapper._build_component_op` upserts on
  `{"rootWorkspace": workspace_id, "name": node.name}` and sends `typeId`, the
  `description` with its `Source: <source> | Type: <resource_type>` line,
  `parent` (when the parent is in the tree), `Inherent_Risk_Score`,
  `Residual_Risk_Score`, `Survey_Owner_Email` when an owner e-mail is found, and
  every `ATTRIBUTE_REGISTRY` field the source has a value for, all in
  `customFields`: with the default mappings `ServiceNow_SysID`, `Dog_Tag_APM`,
  `Dog_Tag_TRMP`, `CSDM_Class`, `CSDM_Domain`, `CSDM_Lifecycle_Stage`,
  `CSDM_Lifecycle_Status`, `TBM_Cost_Pool`, `TBM_Tower`, `TBM_Sub_Tower`,
  `Cost_Center`, `CALM_Unique_ID` and, for AI systems (ADR 0030), `AI_Risk_Tier`,
  `AI_Approval_Status`, `AI_Model_Family`, `AI_Hosting_Type`, `AI_System_ID` and
  `AI_Asset_Kind`, and whatever else the published registry maps, such as
  `data_quality_score`, `data_quality_status` and `missing_required_fields`.
- **Operational notes:**
  - Every field the sync owns (each `ATTRIBUTE_REGISTRY` target,
    `Survey_Owner_Email` and the two risk scores) that the component's type holds
    and the source no longer supplies is sent empty, so an edit to such a field is
    erased on the next sync even when the source has no value for it
    (`ArdoqModelMapper.owned_fields` in `src/ardoq_sync/sync/mapper.py`; the
    flag `feature.clear_unsourced_fields.enabled` turns this off).
  - A published `ATTRIBUTE_REGISTRY` is merged over the built-in default
    mappings, its own entries winning (`RegistryManager.merged_attributes` in
    `src/ardoq_sync/registries.py`). A default mapping's field is published only
    where the workspace model has it.
  - The fix for a wrong value is at its source: ServiceNow for CSDM and TBM
    fields, the resource's tags for the dog-tag and owner, Git for architecture
    fields.

#### Case 3: updating `SURVEY_ANSWER_FIELDS` or unmapped custom fields

- **Result:** preserved across every resync.
- **Why:** `ArdoqModelMapper` removes `SURVEY_ANSWER_FIELDS`
  (`Business_Criticality`, `Data_Classification`, `DR_Plan_Verified`,
  `Architecture_Notes`) from every upsert, even when someone adds them to
  `ATTRIBUTE_REGISTRY`, and warns that "the answers people gave stay"; they are
  never sent, not even empty. A field that no registry entry maps is never in
  the payload either, so the upsert leaves it as it is. This rests on Ardoq
  changing only the custom fields an upsert names, which the live contract check
  `tests/test_contract_ardoq.py` confirms against a tenant (ADR 0024).
- **Operational note:** human attestations collected through Ardoq Surveys and
  Broadcasts are therefore durable on mainline. Keep
  human-owned facts in these fields, and never map a source attribute onto one.

#### Case 4: deleting a synced component or a managed reference and merging it

- **Result:** re-created on the next sync.
- **Why:** `ModelAligner.align_workspace` (`src/ardoq_sync/sync/aligner.py`)
  re-upserts every node of the source's tree, with the references the tree
  declares. `CrossWorkspaceLinkReconciler` (`src/ardoq_sync/sync/link_reconciler.py`),
  `ServiceNowLinks` (`src/ardoq_sync/sync/servicenow_links.py`),
  `TerraformLinks` (`src/ardoq_sync/sync/terraform_links.py`),
  `KubernetesLinks` (`src/ardoq_sync/sync/kubernetes_links.py`) and
  `GcpIdentityLinks` (`src/ardoq_sync/sync/gcp_identity_links.py`) re-create
  every declared link of the managed numeric reference types, in every
  environment, when that link kind is enabled:

| # | Named value (numeric type) | Description | From workspace | To workspace | Enabled by (default off) |
|---|---|---|---|---|---|
| 1 | `ARCHITECTURE_REPOSITORY_REFERENCE_TYPE` | `Implemented by repository` | `architecture` element | `github` repository | `feature.architecture_repository_links.enabled` |
| 2 | `ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE` | `Threat-modelled by` | `architecture` element | `iriusrisk` component | `feature.architecture_threat_model_links.enabled` |
| 3 | `ARCHITECTURE_RUNTIME_REFERENCE_TYPE` | `Realized by runtime resource` | `architecture` deployment or infrastructure node | `azure`, `aws`, `gcp`, `oci` or `vmware` resource | `feature.architecture_runtime_links.enabled` |
| 4 | `THREAT_ENGINE_REFERENCE_TYPE` | `Threatens` | `iriusrisk` knowledge-base threat | cloud or VMware resource it matched | `feature.threat_engine_links.enabled` |
| 5 | `SERVICENOW_DISCOVERY_RUNTIME_REFERENCE_TYPE` | `Discovered as` | `servicenow` Discovery CI | the cloud, VMware or Ansible component it names | `feature.servicenow_runtime_links.enabled` |
| 6 | `SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE` | `Supported by` | `servicenow` Business Application (`APMnnnnn`) | every pushed component whose dog-tag names it | `feature.dog_tag_links.enabled` |
| 7 | `SERVICENOW_DOG_TAG_TECH_PRODUCT_REFERENCE_TYPE` | `Standardized on` | `servicenow` Technology Product (`TRMPnnnnn`) | every pushed component whose dog-tag names it | `feature.dog_tag_links.enabled` |
| 8 | `TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE` | `Manages` | `terraform_cloud` managed resource | the `aws`, `azure`, `gcp` or `oci` resource its state names, or the `vmware` virtual machine with `feature.vmware_platform_properties.enabled` on as well | `feature.terraform_state_links.enabled` |
| 9 | `KUBERNETES_CLOUD_REFERENCE_TYPE` | `Runs on` | `kubernetes` cluster | the `aws`, `azure`, `gcp` or `oci` instances its nodes are, and their managed cluster | `feature.kubernetes_cloud_links.enabled` |
| 10 | `AWS_IAM_RESOURCE_REFERENCE_TYPE` | `Is identity of` | `identity` IAM role | the `aws` Lambda functions, EKS clusters and EC2 instances that run as it | `connector.aws_iam.enabled` |
| 11 | `GCP_IDENTITY_RESOURCE_REFERENCE_TYPE` | `Is the identity of` | `identity` Google Cloud service account | the `gcp` resources whose documents say they run as it | `connector.gcp_identity.enabled` |
| 12 | `OCI_IDENTITY_RESOURCE_REFERENCE_TYPE` | `Admits` | `identity` Oracle Cloud dynamic group | the `oci` resources its matching rule admits | `connector.oci_identity.enabled`, with the OCI source's tree pushed in the same run |
| 13 | `LUCIDCHART_DESIGN_REFERENCE_TYPE` | `Designs` | `lucidchart` design element | the `servicenow` Business Application or Technology Product that owns its dog-tag, and the `aws`, `azure`, `gcp`, `oci` or `vmware` resource it is bound to | `feature.lucidchart_design_workspace.enabled` |

- **Operational notes:**
  - A re-created component is a new Ardoq component with a new ID. References
    people drew to the deleted one, and its Survey answers, do not come back.
  - Each link kind also needs its numeric type configured; a flag that is on
    without its type is logged and skipped.
  - The three ServiceNow kinds (`Discovered as`, `Supported by`,
    `Standardized on`) all start in the ServiceNow workspace, so their
    reference types need exist only in that workspace's model.

#### Case 5: renaming a synced component and merging it

- **Result:** a duplicate for 7 days, then the renamed copy is deleted.
- **Why:** because the upsert matches on `(rootWorkspace, name)`, the next sync
  finds no component of the source's name and creates one. The renamed copy
  still ends with `Source: <source> | Type: <type>`, so
  `ModelAligner._remove_own_orphans` counts it as the source's own, marks it as
  an orphan and, once it has been missing for 7 days (`GC_STALE_DAYS_LIMIT = 7`
  in `src/ardoq_sync/sync/lifecycle.py`), deletes it in every environment,
  audited as `ardoq.component.deleted` with `reason=orphan`.
- **The circuit breaker:** if more than 20% (`GC_SAFETY_THRESHOLD_PERCENT = 0.20`)
  of a source's own unmarked components go missing in one run, nothing is
  deleted and `aligner.deletion_breaker.tripped` is audited. A mass rename trips
  it on every run until an operator accepts the removal with
  `--operation accept_orphans` ([Runbook 17](ardoq_sync_runbooks.md#runbook-17-orphaned-components-and-deletion-records)).
- **Operational notes:**
  - The renamed copy is not updated during its 7 days; it shows stale values.
  - References and Survey answers on the renamed copy are lost with it.
  - If someone also removes the provenance line from the copy's description, it
    becomes a rogue component (case 6) and is never deleted.
  - The same mechanism applies to a rename at the source: renaming an element in
    Git or a record in ServiceNow re-creates the component, and the old one is
    deleted 7 days later.
  - **The exception: a FINOS CALM element.** An element read from CALM carries
    its `unique-id` in `CALM_Unique_ID`. Before the upsert, each environment
    renames in place, by its own component ID, the component that carries that
    `unique-id` under its old name (`src/ardoq_sync/sync/calm_identity.py`),
    so its references, Survey answers and Scenarios stay. It does so only when
    the workspace's field model can be read and lists `CALM_Unique_ID` as a
    writable field of the component's type, exactly one component of the source
    carries the `unique-id`, and no other component of the workspace holds the
    new name once the run's renames are made. Renames go in one batch, so a
    chain or a swap of names keeps every component. A component of the source
    whose `unique-id` the model dropped, and which holds the new name, takes the
    element's old name in exchange and ages out under it. Otherwise the rename
    behaves as above. Each rename is audited as `ardoq.calm.renamed`. A
    component of another source, or one made by hand, that carries the
    `unique-id` is left alone and audited as `ardoq.calm.foreign_carrier`; a
    component of the source that carries another `unique-id` and keeps the
    name is taken over by the upsert and audited as
    `ardoq.calm.name_taken_over`. Add the field to the Architecture-as-Code
    workspace's component types to turn this on.
  - **If the rename request fails** in the primary environment, or a rename is
    pending that cannot be planned because the workspace's field model cannot
    be read, the workspace's tree is not pushed that run and
    `aligner.calm_rename.failed` is audited: the rename may have been made, and
    a push by name could then create a second component. The next run plans the
    rename again. The old name stays marked as an orphan even when a push after
    a rename fails or the deletion breaker trips. A failure that persists holds
    the workspace's sync; removing `CALM_Unique_ID` from the component types
    turns renaming off and lets the push go on by name. Removing
    `calm_unique_id` from the published attribute registry does not: the
    default mapping is merged back in.

#### Case 6: creating a brand-new component by hand in a synced workspace

- **Result:** neither overwritten nor deleted. It lingers indefinitely as an
  un-backed rogue component. A source that later emits a node with exactly the
  same name does not take it over: the node is pushed as `<name> (<source>)`
  instead, and the hand-made component keeps its name, fields and references.
- **Why:** `component_owner(description)` returns `None` when a description has
  no `Source: <source> | Type: <type>` line (or the older `Synced from <source>`
  line of the flat catalogue). `ModelAligner._log_orphans` logs
  `Workspace '<id>': N orphaned component(s) found` on every run, but
  `_remove_own_orphans` deletes only components whose owner is the source being
  synced (or a retired source), never one whose owner is `None`. An upsert
  matches on the name, so `ModelAligner._avoid_foreign_names` renames, before
  the push, every node whose name a component of another source or a hand-made
  one already holds; the run log names them and `aligner.foreign_names.qualified`
  is audited with their count. Two architects' copies of one system therefore
  show up as two components to reconcile, not as one silently rewritten.
- **Call-out:** relying on connector overwrites alone will **not** clean up
  rogue, manually created components if architects merge Scenarios into
  connector-owned workspaces. They accumulate, they look authoritative, and
  nothing removes them. [Guardrail 2](#guardrail-2-enforce-mainline-read-only-and-scenario-only-rbac-on-all-22-synced-workspaces)
  prevents them; [Guardrail 4](#guardrail-4-automated-rogue-component-and-drift-monitoring) finds them.
- **Never** paste a `Source: ... | Type: ...` line into a hand-made component:
  it then belongs to that source and is deleted 7 days later.

#### Case 7: an architect draws a manual reference and merges it to mainline

- **Result:** deleted on the next sync if it uses one of the seven managed
  numeric reference types above; kept if it uses an intra-workspace type
  (`Contains`, `Connects`, `ConformsTo`) or any other reference type.
- **Why:** each managed type is reconciled by
  `ArdoqClient.reconcile_cross_workspace_links` (`src/ardoq_sync/sync/client.py`),
  which makes the references of that type equal the links the sources declare
  and deletes the rest. A manual reference of a managed type is stale when all
  of these hold, and kept otherwise:
  1. its link kind is enabled and its numeric type configured;
  2. it starts in that kind's source workspace (the "From workspace" column);
  3. its target is a component that kind manages: for repository and
     threat-model links, any component of the GitHub repository or IriusRisk
     component type in the target workspace; for the other five kinds, a
     component pushed by a source whose tree this run pushed;
  4. every declaration of that kind for that target workspace resolved in this
     run; an unresolved one stops every stale deletion there.
- **Operational note:** the tree push never deletes a reference, so a manual
  `Contains` or `Connects` stays until one of its ends is deleted. Use the
  managed types for nothing but the sync: Ardoq administrators create them as
  dedicated numeric types, and the bootstrap refuses two link settings that
  share a type.

### 2.3 Keeping Ardoq clean when architects do not always follow directions

Written instructions are not enough at enterprise scale. Hundreds of people
edit the model, Scenarios get merged in a hurry, and a rogue component looks
exactly like a real one. The four guardrails below make the wrong action hard
or impossible, so the right one does not depend on everyone remembering this
guide. They are Ardoq configuration plus the
platform's own monitoring.

#### Guardrail 1: lock workspace metamodels strictly

- Configure each of the 22 workspaces so its metamodel permits only the
  component types, directed reference types (valid source type to target type
  pairs) and custom fields mapped for that workspace in `TYPE_REGISTRY` and
  `ATTRIBUTE_REGISTRY` (defaults `DEFAULT_TYPE_REGISTRY` and
  `DEFAULT_ATTRIBUTE_REGISTRY` in `src/ardoq_sync/registries.py`; the full list
  per workspace is in [3.2](#32-csdm-50-classes-and-workspace-metamodels)).
- A Scenario edits the same workspaces, under their models, so a locked
  metamodel stops ad-hoc types (an AWS compute node in `collibra`, an unapproved
  reference direction) inside Scenarios too (Ardoq behaviour; confirm in your
  organisation).
- The sync holds itself to the same models. Before every push,
  `ArdoqClient.push_qualified_tree` fetches the target workspace metamodel and
  `ArdoqModelMapper.set_metamodel` indexes its component types. A node no
  registry key maps takes `ARDOQ_COMPONENT_TYPE_ID`; a mapped type missing from
  the workspace model falls back to `ARDOQ_FALLBACK_COMPONENT_TYPE_ID` with the
  warning `not in target workspace metamodel`. Keeping the workspace metamodels and
  the published `TYPE_REGISTRY` aligned means that warning never
  appears, for human Scenarios and automated pushes alike.
- Fields are held to the model the same way: the client reads the workspace
  context and the mapper publishes a field only where the component's type holds
  it, warning `not writable fields of their component type` for any other. A
  field missing from a type's model is therefore not published at all, so the
  warning is the signal to add it to the metamodel.

#### Guardrail 2: enforce mainline read-only and Scenario-only RBAC on all 22 synced workspaces

- Grant Writer or Administrator on the 22 synced mainline workspaces only to the
  `ardoq-sync` service account whose tokens are `ARDOQ_API_TOKEN_4`,
  `ARDOQ_API_TOKEN_3`, `ARDOQ_API_TOKEN_2` and `ARDOQ_API_TOKEN_1`.
- Grant human architect groups Reader on mainline plus the right to create and
  contribute to Scenarios, with merging a Scenario into mainline disabled for
  the 22 connector-owned workspaces: `default`, `architecture`, `servicenow`,
  `azure`, `aws`, `gcp`, `oci`, `vmware`, `ansible`, `github`, `collibra`, `ace`,
  `b2bi`, `iriusrisk`, `lucidchart`, `jira`, `databricks`, `kubernetes`, `terraform_cloud`, `identity`, `product_reference` and `architecture_scorecard`. Merging writes to mainline, so Reader on mainline
  should prevent it; confirm with your Ardoq administrator how your
  organisation's permission model enforces this.
- Ardoq Surveys and Broadcasts are answered through their own respondent
  permissions, so owners and architects can still update
  `SURVEY_ANSWER_FIELDS` (`Business_Criticality`, `Data_Classification`,
  `DR_Plan_Verified`, `Architecture_Notes`) without mainline write access. Configure the surveys so, and verify it before you remove write
  access.
- With this guardrail in place, cases 2, 4, 5, 6 and 7 of the matrix cannot
  happen by accident.

#### Guardrail 3: an optional 16th human-authored Strategy workspace

- If Enterprise Architects need to author purely strategic objects (Business
  Capability, Value Stream, Strategic Initiative, Architecture Principle) in
  Ardoq rather than in ServiceNow (`cmdb_ci_business_capability`, which the
  ServiceNow connector reads by default) or in Git, isolate them in a separate
  15th workspace that no connector writes, with its own locked strategic
  metamodel.
- Allow Scenario merges only in that workspace. Link outbound from it with
  reference types the sync does not manage (for example `Realized by` or
  `Invests in`) to synced Business Applications in `servicenow` and Context
  elements in `architecture`, so the 22 synced workspaces stay entirely
  machine-reconciled.
- The sync never reads or writes the 15th workspace, so nothing there is
  overwritten or deleted. One caveat: a link to a synced component is lost when
  that component is re-created (a rename at the source, case 4 or case 5), so
  link to components whose names are stable, such as ServiceNow Business
  Applications.

#### Guardrail 4: automated rogue-component and drift monitoring

- **Rogue components.** Alert in Cribl or the platform logs on the
  `ModelAligner` warning `orphaned component(s) found`. A count that rises
  without a source change is an out-of-band mainline edit, usually a hand-made
  component (case 6). An Ardoq report over the 22 synced workspaces for
  components whose description lacks `| Type:` lists them.
- **Deletions and breakers.** Alert on the audit events
  `aligner.deletion_breaker.tripped`, `aligner.deletion.off` (a switch was left
  off, and nothing is cleaned up), `aligner.orphans.marked`,
  `aligner.orphans.spared`, `aligner.replaced.removed` and `ardoq.component.deleted`; `breaker_trips` in `mv_platform_sync_slo` counts
  the source runs whose deletion breaker held back deletions.
  `aligner.orphans.left` names the due orphans an environment kept because
  each holds a component that stays there, or is a duplicate that is kept
  ([Runbook 40](ardoq_sync_runbooks.md#runbook-40-show-one-component-for-each-real-thing));
  move or delete what holds one,
  in the environment it names, and it goes on the next run.
  `sync.tree_references.removed` says, once a source in a run that removed
  any, how many references a tree read whole no longer stated between its
  own components and lost (`count`); `sync.tree_references.by_hand` says how
  many it left because the sync did not write them (ADR 0060, ADR 0064);
  `tree_references.reconciled` says, of each environment that deleted,
  marked or left any for a later run, how many of each. A reference goes
  only after two whole reads in a row leave it out, and one drawn by hand
  never goes: to remove a hand-made `Peers With`, `Depends On` or other
  such reference, delete it in Ardoq. A `sync.tree_references.by_hand` count
  that stays above zero names references of the network's types, or of the
  VMware dependencies' type, between a source's own components that do not
  end with the sync's line: drawn by somebody,
  written by a run before the line existed, or cut at a length limit. They
  are left for as long as they are there. Do not copy the line
  `Source: <source> | Synced reference` into a reference of your own: it
  makes the reference the sync's to remove.
- **Bronze copy not used.** The warning `The last Bronze copy is not used to
  tell what is gone` says that a cloud's records are not what the last push
  left in Ardoq: the copy could not be read, a run pushed the tree without
  writing it, a job was stopped before it saved its state, the state was
  reset, or the Bronze copy was restored without the state. Every component of a
  type that was not listed in every region is kept for that run, and
  deletion under the regions that listed whole resumes with the run after
  one that wrote the copy and pushed. It needs no action unless it repeats
  every run, which means the copy is never written or never read back.
  After restoring the whole volume, the state file and the Bronze copies
  together, reset the sync state (or the sources restored) before the next
  run: the two then agree with each other and not with Ardoq, and nothing
  else tells the sync so. Reset it too after rolling back across the release
  that keeps this record (`tree_copies` in sync state): the release before
  it keeps the record unchanged while it pushes, so a full reset while
  rolled back, or a reset of the cloud sources before the first run once
  this release is back, is needed. Run a command that changes the sync
  state, a reset among them, only between runs: a run writes the whole
  state file ahead of each cloud's push, from the file as it read it then,
  and does not merge what a command wrote in the meantime. The error `The
  sync state could not be written before its tree is pushed` names a source
  whose record could not be written ahead of its push; with `Not pushed this
  run`, the source's tree would have reached Ardoq without its Bronze copy
  and was not pushed, which fails the run.
- **Components found gone.** A cloud's Bronze copy keeps the record of a
  component that a region listing its type whole no longer holds, with
  `found_gone_since` in its `extra_fields`, until Ardoq has deleted a
  component of its type and name or the region lists it again. The
  canonical model, drift and the product diagrams leave such a record out.
  One that stays past the grace period means Ardoq still spares the
  component while a region is refused its type: either a component under
  that region shares its name, or Ardoq knows the component by a name
  qualified because of a namesake, `<name> (<parent's name>)`, which is kept
  until every region lists the type whole and then goes after the grace
  period. A run with the aligner or orphan deletion off keeps no such
  record. Once both are on again, the first run marks what a region listed
  whole without.
- **Kinds a source cannot list.** Alert on `sync.kind.unread`: it is audited
  once a kind at the end of every push, with one warning, for as long as a
  source is refused an optional listing, and says since when, the day of the
  last read, whether the components are `carried`, `spared` or `withheld` and
  how many they are. The same is in sync state under `unread_kinds`, in the
  description of each such component in Ardoq (`Not read since <date>`) and
  in `not_read_since` in Bronze and the canonical model (Runbook 17). Alert on
  `sync.read.held` as well: a source read something it could name no type
  for, so none of its deletions is made while it lasts, and it says since
  when. Alert on `ardoq.identity.key_conflict` too: a person's component was
  copied, and none of the copies is renamed or removed until one is left.
- **Link health.** `cross_workspace_links.reconciled` is audited for every link
  kind with created, deleted and unresolved counts; unresolved links also count
  in the run's signed data quality evidence (`v_evidence_data_quality`).
- **Drift.** Run `ardoq-sync --drift --fail-on-drift` after each sync. It
  compares the declared runtime bindings with the discovered inventory and exits
  `3` on `phantom` (declared, not running), `shadow` (running, not declared) or
  `configuration` drift, or any high `resiliency` finding. Each finding lands in
  `v_evidence_drift_findings` ([Runbook 14](ardoq_sync_runbooks.md#runbook-14-architecture-drift-detection)).

### 2.4 The three safe modeling patterns and the closed-loop convergence workflow

Architects model target, transitional and as-is architecture in three places,
each for what it is good at. Mainline then converges by itself as reality
changes.

**Pattern A: visual design and stakeholder collaboration in Ardoq Scenarios.**
Branch the relevant workspaces into a Scenario to model target states, compare
options and run dependency and blast-radius analysis for the ARB. A Scenario is
a workbench, not a delivery mechanism: never merge Scenario edits into the 17
synced mainlines. Its outcome is a decision and a pull request.

**Pattern B: authoritative target and as-designed architecture in Git.**
Graduate an ARB-approved design by opening a pull request to the modular C4
repository (`01-context/` to `10-standards/`, plus `policies/`), validated against
`examples/architecture-repository/.schema/architecture-v2.schema.json`. Declare
`implementsPattern` on the Context or Container element, `repositories`
(GitHub `owner/name`), `threatModelComponents` (IriusRisk `project` and
`component`) and `runtime` bindings (`azure`, `aws`, `gcp`, `oci` or `vmware`)
on deployment and infrastructure nodes, and the dog-tag in `fields`. Once
merged, the next sync publishes it to the `architecture` workspace. Until the
resources exist, `ardoq-sync --drift` reports each unbuilt runtime binding as
`phantom` drift, which is a live delivery burndown.

**Pattern C: automatic mainline convergence through ServiceNow and the
dog-tag.** Register the Business Application in `cmdb_ci_business_app`
(`APMnnnnn`) and the Technology Product in `sn_tech_product` (`TRMPnnnnn`), and
apply the dog-tag in Terraform, Ansible, cloud tags, vSphere tags, GitHub topics
and middleware fields. As delivery teams deploy, the 6-hour sync discovers the
resources, stamps their CSDM 5.0 class, links them (`Supported by`,
`Standardized on`, `Discovered as`, `Implemented by repository`,
`Threat-modelled by`, `Realized by runtime resource`), allocates their
Apptio and Cloudability cost (`vw_fact_entity_finops_current`) and drives
`phantom`, `shadow`, `configuration` and `resiliency` drift to zero. Then close
or archive the Scenario.

```mermaid
sequenceDiagram
    autonumber
    participant ARC as Architect
    participant SC as Ardoq Scenario
    participant ARB as ARB
    participant GIT as Git C4 repository
    participant SN as ServiceNow CMDB
    participant IAC as Terraform and Ansible
    participant SYNC as ardoq-sync every 6 hours
    participant ML as Ardoq mainline PROD then UAT QA DEV
    ARC->>SC: Branch the synced workspaces and model the target state
    ARC->>ARB: Present options with blast radius and Genie evidence
    ARB-->>ARC: Approve, with conditions or exceptions
    ARC->>SN: Register APMnnnnn and TRMPnnnnn
    ARC->>GIT: Pull request with C4 YAML, implementsPattern and runtime bindings
    GIT->>GIT: Seven policy rules, risk link and exposure check
    GIT-->>ARC: Merge to main
    SYNC->>ML: Publish the architecture tree
    Note over SYNC,ML: The drift check reports unbuilt bindings as phantom drift
    ARC->>IAC: Provision with the dog-tag on every resource
    SYNC->>ML: Discover resources, stamp CSDM, reconcile the managed links
    SYNC->>ML: Allocate TBM cost and score data quality
    Note over SYNC,ML: Phantom, shadow, configuration and resiliency drift reach zero
    ARC->>SC: Close or archive the Scenario without merging it
```

---

## 3. Workspace Ownership, CSDM 5.0, Survivorship and Metamodel Matrix

### 3.1 Ownership and source of truth

Each workspace's configured ID is the named value below; an environment whose
Ardoq organisation uses a different ID sets `<named value>_4` (PROD), `_3`
(UAT), `_2` (QA) or `_1` (DEV). All of them come from `WORKSPACES` in
`scripts/_bootstrap_fields.py`. IriusRisk, Lucidchart and Architecture-as-Code
fall back to `default` when their own ID is blank; the other connectors are not
created without their own workspace ID.

| Workspace key | APIM named value | Source and connector flag | Primary owner | Consuming disciplines | Where changes must originate |
|---|---|---|---|---|---|
| `default` | `ARDOQ_WORKSPACE_ID` | `Entrio`, `connector.entrio.enabled` (default on; read only with `ENTRIO_ANSWERS=api`) | EA | SA, DA, business owners | The Entrio catalogue |
| `architecture` | `ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID` | `ArchitectureAsCode`, `connector.architecture_as_code.enabled`; GTI and Sentinel intelligence is published here ([ADR 0002](adr/0002-threat-intel-in-the-architecture-workspace.md)) | SA (EA for context, patterns and `10-standards/`) | IA, DA, ARB | Pull requests to the Git C4 repository |
| `azure` | `AZURE_ARDOQ_WORKSPACE_ID` | `Azure`, `connector.azure.enabled` (default on) | IA | SA, DA, CISO | Azure, through Terraform and tags |
| `aws` | `AWS_ARDOQ_WORKSPACE_ID` | `AWS`, `connector.aws.enabled` | IA | SA, DA, CISO | AWS, through Terraform and tags |
| `gcp` | `GCP_ARDOQ_WORKSPACE_ID` | `GCP`, `connector.gcp.enabled` | IA | SA, DA, CISO | GCP, through Terraform and labels |
| `oci` | `OCI_ARDOQ_WORKSPACE_ID` | `OCI`, `connector.oci.enabled` | IA | SA, DA, CISO | OCI, through Terraform and freeform or defined tags |
| `vmware` | `VMWARE_ARDOQ_WORKSPACE_ID` | `VMware`, `connector.vmware.enabled` | IA | SA, CISO | vCenter, through vSphere tags |
| `github` | `GITHUB_ARDOQ_WORKSPACE_ID` | `GitHub`, `connector.github.enabled` | SA | IA, CISO | GitHub repositories, topics and custom properties |
| `collibra` | `COLLIBRA_ARDOQ_WORKSPACE_ID` | `Collibra`, `connector.collibra.enabled` | DA | SA, CDO | Collibra |
| `ace` | `ACE_ARDOQ_WORKSPACE_ID` | `IBM_ACE`, `connector.ibm_ace.enabled` | SA (integration) | IA, DA | IBM App Connect Enterprise |
| `b2bi` | `B2BI_ARDOQ_WORKSPACE_ID` | `IBM_B2BI`, `connector.b2bi.enabled` | SA (integration) | DA, CISO | IBM Sterling B2Bi |
| `ansible` | `ANSIBLE_ARDOQ_WORKSPACE_ID` | `Ansible`, `connector.ansible.enabled` | IA | SA | AWX inventories, groups and host variables |
| `iriusrisk` | `IRIUSRISK_ARDOQ_WORKSPACE_ID` | `IriusRisk` and `IriusRiskLibrary`, `connector.iriusrisk.enabled` | SA (security architecture) | IA, CISO | IriusRisk projects in `IRIUSRISK_PROJECTS`; the knowledge base by `--migrate-iriusrisk` |
| `servicenow` | `SERVICENOW_ARDOQ_WORKSPACE_ID` | `ServiceNow`, `connector.servicenow.enabled` | EA (portfolio) and IA (Discovery CIs) | All, CFO | ServiceNow CMDB |
| `lucidchart` | `LUCIDCHART_ARDOQ_WORKSPACE_ID` | `Lucidchart`, `connector.lucidchart.enabled`; a static Lucid API key (`LUCIDCHART_API_KEY`, `DocumentReadonly` grant) whose owner's access is the scope | SA (drawings) | EA, IA, ARB | Lucidchart documents; C4 shapes declare `c4_level`, owners and the dog-tag as shape custom data. With `feature.lucidchart_design_workspace.enabled` on, the architects' designs only, shared with no other source and compared with what runs ([ADR 0065](adr/0065-lucidchart-designs-in-a-workspace-of-their-own.md)) |
| `jira` | `JIRA_ARDOQ_WORKSPACE_ID` | `Jira`, `connector.jira.enabled`; an account and API token (`JIRA_USER_EMAIL`, `JIRA_API_TOKEN`) with read access to the site at `JIRA_BASE_URL` | Delivery leads | EA, SA, ARB | Jira: a project's or an epic's labels carry the dog-tag as `dog-tag-apm12345` |
| `databricks` | `DATABRICKS_ARDOQ_WORKSPACE_ID` | `Databricks`, `connector.databricks.enabled`; one workspace on any cloud (`DATABRICKS_SOURCE_HOST`), read as a service principal of it (`DATABRICKS_SOURCE_CLIENT_ID`, `DATABRICKS_SOURCE_CLIENT_SECRET`) or, on Azure without one, as the sync's own identity | Data platform owners | EA, IA, SA | Databricks: Unity Catalog and the workspace's own settings; a catalog's or a schema's properties and a resource's tags carry the dog-tag |
| `kubernetes` | `KUBERNETES_ARDOQ_WORKSPACE_ID` | `Kubernetes`, `connector.kubernetes.enabled`; one or more clusters of any flavour, each read through its own API server with the token of a read-only service account (`KUBERNETES_CLUSTERS`) | Platform owners | EA, SA, IA | The cluster: a resource's labels and annotations carry the dog-tag and the owner, or its namespace's where it has none |
| `terraform_cloud` | `TERRAFORM_CLOUD_ARDOQ_WORKSPACE_ID` | `TerraformCloud`, `connector.terraform_cloud.enabled`; HCP Terraform or a Terraform Enterprise host, declared in a mapping file and read with a read-only token (`TERRAFORM_CLOUD_API_TOKEN`); no state is read unless `feature.terraform_state_links.enabled` is on, and then only resource IDs (ADR 0042) | Platform owners | EA, SA, IA | HCP Terraform: a workspace's tag of the form `dog-tag-apm12345` names its application |
| `identity` | `IDENTITY_ARDOQ_WORKSPACE_ID` | `EntraID`, `connector.entra_id.enabled`; one Microsoft Entra tenant, read through Microsoft Graph as the sync's own Azure identity, which needs the application permissions `Application.Read.All`, `Directory.Read.All` and `Policy.Read.All`; sign-in activity only with `feature.entra_sign_in_activity.enabled` and `AuditLog.Read.All` (ADR 0047). `AwsIam`, `connector.aws_iam.enabled`; one AWS account, read with the AWS source's access key, which needs `iam:GetAccountAuthorizationDetails` and, for credentials, `iam:GenerateCredentialReport` and `iam:GetCredentialReport` (ADR 0054). `GCPIdentity`, `connector.gcp_identity.enabled`; one Google Cloud project, read from Cloud Asset Inventory as the GCP source's service account, which needs `roles/cloudasset.viewer` on the project and, for the roles held above it, `cloudasset.assets.searchAllIamPolicies` on its folders and organisation (a custom role holding that one permission) and, for custom roles, `iam.roles.get`; last authentication only with `feature.gcp_identity_activity.enabled`, the Policy Analyzer API and `roles/policyanalyzer.activityAnalysisViewer` (ADR 0055). `OCIIdentity`, `connector.oci_identity.enabled`; one Oracle Cloud tenancy's default identity domain, read through the Identity API with the OCI source's key, whose group needs `inspect all-resources in tenancy` and, for the credentials of users other than its own, `read users in tenancy` (ADR 0056) | SA (security architecture) | EA, IA, CISO | Microsoft Entra ID: an app registration's or a service principal's tag of the form `dog-tag-apm12345` names its application; owners, credentials and permissions are corrected in Entra ID. AWS IAM: a role's or a user's `dog-tag` tag names its application, as on every AWS resource; keys, policies and trust are corrected in IAM. Google Cloud: a service account's description holds the word `dog-tag-apm12345`; keys, roles and who may act as an account are corrected in Google Cloud IAM. Oracle Cloud: a user's, group's, dynamic group's or policy's free-form or defined tag names its application and its owner; credentials, second factors and policy statements are corrected in the Oracle Cloud console |
| `product_reference` | `PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID` | `ProductReference`, `connector.product_reference.enabled`; built by the sync from the trees of the other sources, with the capabilities of the products the library at `PRODUCT_REFERENCE_PATH` describes | EA | SA, IA, ARB | The other sources: nothing is edited here, and a product is corrected in the source its instances come from or in the library |
| `architecture_scorecard` | `ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID` | `ArchitectureScorecard`, `connector.architecture_scorecard.enabled`; built by the sync from the trees of the other sources and the rules of `scorecard_rules.json` | EA | SA, IA, ARB | The other sources and the rule file: nothing is edited here. A score changes when the resource it read changes, or when a rule does |

Connectors other than Azure and Entrio default off; each is turned on by its
flag once its settings are in API Management ([Configuration](ardoq_sync_config_management.md)).

### 3.2 CSDM 5.0 classes and workspace metamodels

`src/ardoq_sync/csdm.py` defines the five CSDM 5.0 domains and twenty-two classes, four of them the AI
classes of ServiceNow AI Control Tower (ADR 0030), four the hardware, entitlement
and subscription classes of ServiceNow HAM and SAM (ADR 0032) and one the
architecture decisions of ServiceNow Enterprise Architecture (ADR 0084):

| CSDM 5.0 domain | Classes |
|---|---|
| Foundation | Technology Product Model, AI Product Model, Hardware Product Model |
| Design and Planning | Business Capability, Business Application, Information Object, Value Stream, Value Stream Stage, Architecture Decision |
| Build and Integration | SDLC Component, AI Digital Asset, Software Entitlement, SaaS Subscription |
| Service Delivery | Application Service, Technical Service, Technical Service Offering, Infrastructure CI, AI Function, AI Application, Hardware Asset |
| Service Consumption | Business Service, Business Service Offering |

ServiceNow records carry their own class. For every other source, the canonical
model derives the class from the entity class (`ENTITY_CLASS_CSDM` in
`src/ardoq_sync/canonical/csdm.py`), and the domain always from the class.

| Workspace | Component types the connector emits, by depth (enforce these in the metamodel) | CSDM class the canonical model derives |
|---|---|---|
| `default` | Entrio `Application` (registry key `Entrio_Application_0`, default type `Business Application`) | None of its own: Entrio records are organisation-level; once `EXACT_DOG_TAG` joins one to its ServiceNow Business Application, the entity takes that class |
| `architecture` | The six C4 levels (Context, Container, Component, Code, DeploymentNode, InfrastructureNode), `Reference Pattern` and `Pattern Building Block`, `Risk Register` and `Risk`, `Technology Catalogue` and `Technology Standard`, `Threat Intelligence` with `Vulnerability`, `Threat Actor`, `Intrusion Set`, `Campaign`, `Malware`, `Attack Technique` | Context: Business Application; Container: Application Service; Component and Code: SDLC Component; deployment and infrastructure nodes: Infrastructure CI; Technology Standard: Technology Product Model; risks and patterns: none |
| `azure` | `Subscription` (0), `Region` (1), each resource under its lower-case Resource Graph type (2) | Resources: Infrastructure CI |
| `aws` | `AWSAccount` (0), resource type and CloudFormation stack (1), resources such as `AWS-EC2-Instance` (2) | Resources: Infrastructure CI |
| `gcp` | `GCPProject` (0), `GCPLocation` (1), each Cloud Asset (2) | Resources: Infrastructure CI |
| `oci` | `OCITenancy` (0), `AvailabilityDomain` (1), each resource (2) | Resources: Infrastructure CI |
| `vmware` | `VMwareDatacenter` (0), `VMwareCluster` or `VMwareStandaloneGroup` (1), `VMwareESXiHost`, `VMwareVirtualMachine`, `VMwareDatastore`, `VMwareNetwork` (2) | Resources: Infrastructure CI |
| `github` | `GitHubOrganization` (0), `GitHubRepository` (1), `GitHubUser` (2), `ProgrammingLanguage` and `SoftwareLibrary` (3) | Repositories: SDLC Component |
| `collibra` | `CollibraSystem` (0) with `CollibraDataset` (1); `CollibraCommunity` (0) with `CollibraDomain` (1); `Flows To` lineage as connections | `CollibraSystem`: Business Application; domains and data sets: Information Object |
| `ace` | `IntegrationServer` (0), `ACEApplication` (1), `ACEMessageFlow` (2), `ACEMessageNode` (3) | Integration flows: Application Service |
| `b2bi` | `B2BiAdapter`, `B2BiBusinessProcess`, `B2BiTradingPartner`, `B2BiDataMap` | Integration: Application Service |
| `ansible` | `AWXInventory` (0), `AWXGroup` (1), `AWXHost` and `AWXJobTemplate` (2) | Hosts: Infrastructure CI |
| `iriusrisk` | `IriusRiskProject` (0), `IriusRiskComponent` (1), `IriusRiskThreat` and `IriusRiskCountermeasure` (2); knowledge base `Threat`, `Weakness`, `Countermeasure` | None (threat models) |
| `lucidchart` | `LucidchartDocument` (0, default type `Diagram`), `LucidchartPage` (1, `Diagram Page`), `LucidchartGroup` and `LucidchartShape` (2 and below, `Diagram Element` by the keys `Lucidchart_LucidchartShape` and `Lucidchart_LucidchartGroup`); a shape whose custom data declares `c4_level` can take a type of its own through `Lucidchart_<C4 level>`; lines as `Connects`. With the design workspace on, a shape at a level is `LucidDesign<level>` and takes the level's type by default, and the comparison adds `LucidDesignConsistency` (0, `Design Consistency`) and `LucidDesignFinding` (1, `Design Finding`) | Shapes declared at a C4 level: that level's class, as in `architecture`; documents, pages and other shapes: none (`DIAGRAM`, `DIAGRAM_PAGE`, `DIAGRAM_ELEMENT`) |
| `jira` | `JiraSite` (0, default type `Delivery Tool`), `JiraProject` (1, `Project`) and `JiraEpic` (2, `Initiative`) | None: delivery work is not part of the estate (`DELIVERY_PROJECT`, `DELIVERY_EPIC`) |
| `databricks` | `DatabricksWorkspace` (0, default type `Data Platform`); `DatabricksCatalog` (1, `Data Catalog`) and `DatabricksResourceGroup` (1, `Resource Group`); `DatabricksSchema` (2, `Data Schema`), `DatabricksJob` and `DatabricksPipeline` (2, `Data Pipeline`), `DatabricksServingEndpoint` (2, `AI Service`), `DatabricksSqlWarehouse` and `DatabricksCluster` (2, `Infrastructure CI`) | The workspace `CLOUD_ACCOUNT`, catalogs and groups `CLOUD_GROUPING`, a schema `DATA_ASSET`, every other resource `CLOUD_RESOURCE` |
| `kubernetes` | `KubernetesCluster` (0, default type `Kubernetes Cluster`); `KubernetesNamespace` (1, `Namespace`); `KubernetesDeployment`, `KubernetesStatefulSet`, `KubernetesDaemonSet` and `KubernetesCronJob` (2, `Workload`), `KubernetesService` (2, `Service Endpoint`), `KubernetesIngress` (2, `Ingress`) | The cluster `CLOUD_ACCOUNT`, a namespace `CLOUD_GROUPING`, every other resource `CLOUD_RESOURCE` |
| `terraform_cloud` | `TerraformOrganization` (0, default type `Terraform Organization`); `TerraformProject` (1, `Terraform Project`) and `TerraformModule` (1, `Terraform Module`); `TerraformWorkspace` (2, `Terraform Workspace`); `TerraformResource` (3, `Terraform Managed Resource`) | None: infrastructure as code describes how the estate is managed and is not a CSDM class |
| `identity` | `EntraTenant` (0, default type `Identity Tenant`); `EntraApplication` (1, `App Registration`); `EntraServicePrincipal` (2 beneath its registration, 1 otherwise, `Service Principal`); `EntraManagedIdentity` (1, `Managed Identity`), `EntraApi` (1, `Protected API`) and `EntraConditionalAccessPolicy` (1, `Conditional Access Policy`); `AwsIamAccount` (0, `Identity Tenant`), `AwsIamRole` (1, `IAM Role`) and `AwsIamUser` (1, `IAM User`); from Google Cloud, `GcpIdentityProject` (0, `Identity Project`), `GcpServiceAccount` and `GcpExternalServiceAccount` (1, `Service Account`) and `GcpServiceAccountKey` (2, `Service Account Key`) | None: an identity is not a CSDM class; it names its application by the dog-tag, a managed identity its Azure resource by `Entra_Azure_Resource_ID`; an AWS resource names the role it runs as in `Runs_As_Identity`, and a Google Cloud resource the account it runs as in `GCP_Service_Account` |
| `product_reference` | `ProductVendor` (0, default type `Vendor`); `ReferenceProduct` (1, `Reference Product`); `ProductCapability` (2, `Product Capability`) | None: the reference is not in the canonical model, which holds the instances it is built from |
| `architecture_scorecard` | `ScorecardSet` (0, default type `Scorecard Set`); `ApplicationScorecard` (1, `Application Scorecard`); `ScorecardFinding` (2, `Scorecard Finding`) | None: a scorecard is a statement about an application, not a part of the estate. In the canonical model it has a class of its own, `ARCHITECTURE_SCORECARD`, and is matched, related and counted with nothing (ADR 0090). Read it in the Gold views `vw_application_scorecards_current` and `vw_application_scorecard_findings_current`, or in the read model, in `v_architecture_scorecards` and `v_architecture_scorecard_findings` |
| `servicenow` | The CSDM classes, by `TYPE_REGISTRY` keys `ServiceNow_<resource type>_2`: `BusinessApplication`, `TechnologyProduct`, `BusinessServiceOffering`, `TechnicalServiceOffering` and each CI class (`cmdb_ci_business_capability`, `cmdb_ci_information_object`, `cmdb_ci_sdlc_component`, `cmdb_ci_service_discovered`, `cmdb_ci_service_auto`, `cmdb_ci_service_technical`, `cmdb_ci_service_business`, `cmdb_ci_vm_instance`, `cmdb_ci_server`, `cmdb_ci_linux_server`, `cmdb_ci_win_server`, `cmdb_ci_db_instance`, `cmdb_ci_storage_volume`, `cmdb_ci_appl`); with HAM or SAM on, `HardwareProductModel`, `HardwareAsset` (an asset that names no CI read in the run), `SoftwareEntitlement` and `SaaSSubscription` (ADR 0032); with the business architecture on, `ValueStream` and `ValueStreamStage` (ADR 0046) | Its own, from `SERVICENOW_CLASS_CSDM` |

Every workspace that receives a tree also needs `ARDOQ_COMPONENT_TYPE_ID` and
`ARDOQ_FALLBACK_COMPONENT_TYPE_ID` in its model, the `Contains` and `Connects`
reference types, and the custom, risk score and survey fields. The seven managed reference types
of [case 4](#case-4-deleting-a-synced-component-or-a-managed-reference-and-merging-it)
live in the workspace their links start from: `architecture`, `iriusrisk` and
`servicenow`.

The fields a workspace may hold come with built-in defaults for all 22
workspaces (`DEFAULT_ATTRIBUTE_REGISTRY` in `src/ardoq_sync/default_registries.py`,
ADR 0031), so a published `ATTRIBUTE_REGISTRY` names only what a tenant changes.
A default field is still published only where the workspace context confirms the
component type holds it and the API may write it (ADR 0024), and no default ever
names one of the `SURVEY_ANSWER_FIELDS`. Run
`python scripts/bootstrap_platform.py --config <file> --export-ardoq-blueprint` to
write, for each workspace, the fields each component type should hold.

| Group | Fields |
|---|---|
| Identity | `ServiceNow_SysID`, `Dog_Tag_APM`, `Dog_Tag_TRMP`, `CSDM_Class`, `CSDM_Domain`, `CSDM_Lifecycle_Stage`, `CSDM_Lifecycle_Status`, `CALM_Unique_ID`, `Serial_Number`, `FQDN`, `IP_Address` |
| Portfolio | `Architecture_Type`, `Business_Unit`, `Department`, `Application_Criticality`, `Data_Sensitivity`, `Environment`, `Location`, `Operational_Status`, `Last_Discovered`, `Discovery_Source`, `Vendor`, `Version`, `Edition`, `CPE`, `End_Of_Life_Date`, `End_Of_Support_Date` |
| Cost | `TBM_Cost_Pool`, `TBM_Tower`, `TBM_Sub_Tower`, `Cost_Center`, `TBM_Service_Category`, `TBM_Actual_Cost`, `TBM_Budget_Cost`, `TBM_Currency`, `TBM_Fiscal_Period` |
| Architecture | `C4_Level`, `Technologies`, `Reference_Pattern_ID`, `Pattern_Role`, `Resiliency_Compliance_Status`, `Resiliency_Score`, `RTO_Minutes`, `Pattern_Version`, `Pattern_Category`, `Pattern_Cardinality`, `Allowed_C4_Levels`, `Allowed_Technologies`, `NFR_Tier`, `NFR_RTO_Minutes`, `NFR_RPO_Minutes`, `NFR_Multi_Zone`, `Policy_Violation_Count`, `Policy_Violations` |
| Technology catalogue | `Technology_Status`, `Technology_CPE`, `Technology_Replacement`, `Technology_Owner`, `Technology_Catalog_Status`, `Technology_Product`, `Technology_Product_ID`, `Technology_Category`, `Technology_Vendor` |
| Product reference (ADR 0037) | `Reference_Level`, `Instance_Count`, `Sample_Instances`, `Instance_Regions`, `Application_Count`, `Reference_Documents`, `Capabilities_Observed_Instances`, `Capability_In_Use` (checkbox), `Instances_In_Use`, `Instances_Observed`, `Source_Property`, and on a resource of AWS, Azure, Google Cloud, Oracle Cloud or VMware whose product the library describes `Product_Capabilities` |
| Infrastructure as code (ADR 0042) | On HCP Terraform components: `Terraform_Version`, `Terraform_Execution_Mode`, `Terraform_State_Read` (checkbox), `Terraform_Resource_Type`, `Cloud_Provider`, `Cloud_Link_Status`, `Cloud_Resource_Name`. On AWS, Azure, Google Cloud and OCI resources: `Managed_By_Code`, `Terraform_Workspace`, `Terraform_Address` |
| Terraform workspace health (ADR 0043) | On an HCP Terraform workspace: `Terraform_Drift_Status`, `Terraform_Resources_Drifted`, `Terraform_Checks_Failed`, `Terraform_Last_Run_Status`, `Terraform_Last_Applied` (date), `Terraform_Modules`, `Terraform_Providers`, `Terraform_Module_Status`, `Terraform_Triggered_By`, `Terraform_State_Read_By`. On a registry module: `Terraform_Latest_Version`, `Terraform_Versions_In_Use`, `Terraform_Workspaces_Behind` |
| Data stores (ADR 0051) | On a data store: `Data_Store_Kind`, `Data_Classification_Level`, `Data_Classification_Origin`, `Data_Owner_Status`, `Data_Region`, `Data_Secondary_Region`, `Data_Residency`, `Data_Attention`, `Data_Governance_Gaps`, `Data_Application_Spread`, `Data_Cross_Border_Flows`. On what holds data stores: `Highest_Data_Classification`, `Data_Store_Count` (number), `Data_Stores_Not_Classified` (number), `Data_Jurisdictions`, `Data_Residency_Spread`. On a Databricks schema: `Data_Lineage_Status`, `Data_Lineage_Upstream`, `Data_Lineage_Downstream`. All only with `feature.data_architecture.enabled` on |
| Messaging internals (ADR 0062) | With the flag on, a messaging resource the cloud sources already synced changes its component type to one of the four named here on the first run whose workspace model holds that type, and keeps the type it had, with a warning in the run's log, until the model does; a report or viewpoint that selects it by its old type must change with it. On a messaging or streaming resource of Azure, AWS, Google Cloud or Oracle Cloud, a namespace or cluster (`Message Broker`), a stream, topic or queue (`Message Channel`), what consumes one (`Message Consumer`) or a schema (`Message Schema`): `Messaging_Kind`, `Messaging_Service`, `Messaging_Parent`, `Messaging_Tier`, `Messaging_Capacity`, `Messaging_Partitions`, `Messaging_Retention_Hours`, `Messaging_Zone_Redundant`, `Messaging_Network_Access`, `Messaging_Kafka_Surface`, `Messaging_Engine_Version`, `Messaging_Encryption`, `Messaging_Authentication`, `Messaging_Access_Rules`, `Messaging_Geo_Pairing`, `Messaging_Geo_Replication`, `Messaging_Network_Rules`, `Messaging_Application_Groups`, `Messaging_Schema`, `Messaging_Delivery_Kind`, `Messaging_Source`, `Messaging_Delivery_Target`, `Messaging_Dead_Letter_Target`, `Messaging_Dead_Letter`, `Messaging_Consumer_Count`, `Messaging_Attention`, `Messaging_Read_Status`. `Messaging_Capacity`, `Messaging_Partitions`, `Messaging_Retention_Hours` and `Messaging_Consumer_Count` are numbers. `Messaging_Attention` says `No consumer` (every consumer of the kind is a resource listed under it, as a Service Bus topic's are, and none was read), `No consumer recorded` (the control plane names only some consumers, as of an event hub or a Kinesis stream, or one may be held in another project or account, as of a Pub/Sub or SNS topic, and it named none), `No dead-letter target`, `None`, or `Not reported` where what could hold the answer was not read: a kind that could take from the channel or name it as a dead-letter target, or the resource itself. Only `No consumer` and `No dead-letter target` are broadcast. What an Azure namespace holds is named as its resource ID ends, with each listing it is in (`namespace/eventhubs/hub/consumergroups/group`), a topic's subscriptions written `subscription` (`namespace/topics/topic/subscription/name`), since what follows `subscriptions/` is how an Azure subscription is written; a name past 250 characters is cut and ends in a digest of the ID, and `Messaging_Parent` and `Messaging_Source` say the name the other component has in Ardoq. `Messaging_Read_Status` says `Read`, `Partly read` or `Not reported`; a gap is a full answer only under `Read`. Metadata only: an access rule is its name and rights, a network rule set its default action and counts and never an address, an application group its name and its policies' names, a push endpoint its host, a schema its type, and no message, key or connection string is read | The Azure, AWS, GCP and OCI sources and the stamp that links each tree (`src/ardoq_sync/messaging/`), with `feature.messaging_internals.enabled` on | No: the sync owns every one |
| CMDB first (ADR 0045) | On ServiceNow configuration items and on AWS, Azure, Google Cloud, OCI, VMware and Ansible resources: `CMDB_Status`, `CMDB_Differences`, `CMDB_Difference_Count`. On configuration items: `CMDB_Discovered_By`, `CMDB_Enriched_Fields`, `Support_Group`. On discovered resources: `CMDB_CI_Name`, `CMDB_CI_Class`, `CMDB_Supplied_Fields`. Asked for, written and owned only with `feature.cmdb_first.enabled` on; see [the map of data elements](cmdb_data_elements.md) |
| Identity and access (ADR 0047) | On Microsoft Entra ID components: `Entra_App_ID`, `Entra_Sign_In_Audience`, `Identity_Created`, `Entra_Service_Principal_Type`, `Entra_Home_Tenant`, `Identity_Enabled`, `Entra_Owner_Count`, `Entra_Owners`, `Identity_Ownership`, `Identity_Credential_Count`, `Identity_Credentials`, `Identity_Expired_Credentials`, `Identity_Credential_Expires`, `Identity_Credential_Status`, `Identity_Permission_Count`, `Identity_Permissions`, `Identity_Privilege`, `Identity_High_Privilege`, `Entra_Directory_Roles`, `Entra_Azure_Roles`, `Entra_Conditional_Access`, `Entra_Conditional_Access_Policies`, `Identity_Last_Used`, `Identity_Activity`, `Identity_Kind`, `Entra_Azure_Resource_ID`, `Entra_Policy_State`, `Entra_Policy_Scope`, `Entra_Policy_Controls`. The fifteen `Identity_*` fields are the ones every identity source writes, so one report lists every cloud's identities by the same columns. `Identity_Kind` is one list for every cloud; from Entra ID it is `App registration`, `Service principal`, `Managed identity, system assigned` or `Managed identity, user assigned`. `Identity_Ownership` is `Owned`, `No owner`, `Not applicable` or, when the owners were not returned, `Not reported`; `Identity_Credential_Status` is `No credentials`, `Valid`, `Expires soon` (within 30 days), `Expired` or `Managed by Azure`; `Identity_Privilege` is `High privilege` or `High privilege requested`, with the reasons in `Identity_High_Privilege`; `Broad read` or `Broad read requested` for an application permission that reads the whole tenant; `Standard`; `No permissions`; or `Not reported` when what the identity holds is not wholly known and nothing found is high (a role listing was refused, Azure roles were read without Reader on the tenant's root management group, a group that holds a role could not be listed, or a definition was not returned). Roles are classed by ID and by what their definitions allow, never by name, and a role held through a group says so. `Entra_Conditional_Access` is about the service principal's own sign-in: `Covered` or `Report only` by a policy for workload identities that names it, `No Conditional Access policy`, `Not applicable` for a managed identity or an application that is not a single-tenant one of this tenant, or `Not reported`; a policy for users is not cover, and `Entra_Policy_Scope` says which kind a policy is; `Identity_Activity` is `Active`, `Unused` (no sign-in for 90 days), `No sign-in recorded` or `Not reported` |
| AWS identity and access (ADR 0054) | On AWS IAM roles and users, the `Identity_*` fields above (all but `Identity_Enabled`, since IAM has no state that switches a role or a user off, so the field is not asked of an IAM type; `Identity_Expired_Credentials` on a user and the root user, counting a console password that lapsed) and: `AWS_IAM_ARN`, `AWS_IAM_Trust`, `AWS_IAM_Trusted`, `AWS_IAM_Workloads`, `AWS_IAM_Instance_Profiles`, `AWS_IAM_Permissions_Boundary`, `AWS_IAM_Groups`, `AWS_IAM_Console`, `AWS_IAM_Unused_Credentials`, `AWS_IAM_Unique_ID`, `AWS_IAM_Credential_Report_Time` (on the account: when IAM made the credential report the users' credential fields were read from, up to four hours before the run), `AWS_IAM_Resource_Link_Status`, `AWS_IAM_Resource_Applications`; on AWS functions, clusters and instances, `Runs_As_Identity` (`Not reported` on an instance whose profile EC2 did not answer for; while any resource says so no role's links are removed). `AWS_IAM_Resource_Link_Status` says of a role what this run's AWS inventory holds: `Linked`, `Found, no reference type` (`AWS_IAM_RESOURCE_REFERENCE_TYPE` is not set), `Not in inventory` (no function, cluster or instance runs as it), `AWS source not read this run` or `Not reported`; `AWS_IAM_Resource_Applications` names the applications of the resources found. A user's node carries the user's name, or its kind and the start of a digest of IAM's unique ID (`IAM user 4f2a9c1b07de`) with `feature.identity_hide_names.enabled` on, and the whole unique ID is in `AWS_IAM_Unique_ID` either way; no mail address is kept, and a list has an entry for each thing it lists, one cut at fifty ending with `... and N more`. A row of the credential report that does not answer every column gives `Not reported`, never `Valid`, `No credentials` or `No console access`. `Identity_Kind` is `IAM role`, `AWS-managed role` (a service-linked role only a service may assume), `IAM Identity Center role` (a permission set's role, which has an owner and a privilege like any other), `IAM user` or `AWS root user`. `Identity_Ownership` is `Owned` for a dog-tag that names an application or a product, or an owner tag; `No owner`; or `Not applicable` for a role AWS manages and the root user. `Identity_Credential_Status` is `Rotation overdue` (an active access key older than 90 days), `Expired` or `Expires soon` (a password the account's policy makes lapse), `Valid`, `No credentials`, `Managed by AWS` for a role, or `Not reported` without the credential report. `Identity_Privilege` is `High privilege` when a policy allows, on resources a wildcard names, every action, every action but those it names, every action of a service or a sensitive action (the list is `src/ardoq_sync/connectors/aws_iam_sensitive_actions.json`: the well-documented ways to gain access, each with its reason); on every resource, also a wildcard that is not a read; on one named identity or policy of IAM, a sensitive action of IAM or STS, unless it is the user's own key, password or second factor on the user's own self; or when it may assume or pass a named role that is itself high or was not read, with the policy and the reason in `Identity_High_Privilege`. The status errs upward and a reviewer sets a reason aside; `Broad read` for a wildcard of reads; `Standard`; `No permissions`; or `Not reported` when a policy's text was not returned, or a `Resource`, an `Action` or an `Effect` is of a shape that is not understood, and nothing read is high. Only `Allow` statements are weighed. `AWS_IAM_Trust` is the most exposed principal the trust policy allows: `Any AWS principal`, `Federated, any identity of the provider` (a web identity provider trusted with no condition on the token's subject), `Any AWS principal, under a condition`, `Not reported` (a principal or a policy that could not be read, or a `Principal` of a shape that is not understood), `Another account without external ID`, `Another account`, `Federated`, `This account`, `AWS service` or `No principal`. `AWS_IAM_Console` is `Console with MFA`, `Console without MFA`, `No console access` or `Not reported`. `Identity_Activity` is `Active`, `Unused` (not used for 90 days), `No sign-in recorded` or `Not reported` |
| Google Cloud identity (ADR 0055) | On Google Cloud service accounts and their keys, the `Identity_*` fields above (`Identity_Kind` is `Service account, user managed`, `Default service account`, `Service account, Google managed` or `Service account of another project`; `Identity_Created` is on a key, the day it became valid; `Identity_Enabled` is on an account and a key) and what only Google Cloud says: `GCP_Service_Account` (the account's email, also on each resource of the `gcp` workspace that runs as it), `GCP_Workload_Identity_Pool` (on a GKE cluster), `GCP_Service_Account_ID`, `GCP_Default_Service_Account`, `GCP_Public_Access`, `GCP_Key_Age_Status`, `GCP_Key_Age_Days`, `GCP_Key_Algorithm`, `GCP_Key_Origin`, `GCP_Impersonated_By`, `GCP_Impersonator_Count`, `GCP_Can_Impersonate`, `GCP_Used_By`, `GCP_Used_By_Count`, `GCP_Resource_Link_Status`. A count is empty when what it counts was not read whole, and the list beside it then ends in `More may exist: Not reported`. `GCP_Impersonated_By` has an entry for everyone who may act as the account, with the roles that let them: a service account by its address (one of Google's own as `Google service agent <address>`), a person or a group by what stands before the `@` of the address, a member of a kind the source does not read as `principal of a kind not read`; with `feature.identity_hide_names.enabled` on, people, groups, domains and federated identities are one entry that counts them by kind (`3 users, 1 group (names hidden)`), and the count beside the list stays exact. An account the project's own search returned is never `Service account, Google managed`, and one of Google's service agents is a component only when a role it holds is high privilege or it may act as an account. Google's agents do not crowd the lists of the estate's own identities: an agent of the project read that holds only the role Google's reference gives its domain, bound on the project itself and not on a folder or the organisation above, says `Managed by Google` in `Identity_Privilege`, never `High privilege`, with what those roles allow in `Identity_High_Privilege`, so no report, broadcast or chart of high privilege identities counts it; the report "Service Account Keys and Impersonation" lists only components whose `Identity_Privilege` is not `Managed by Google`, and one report, "Google-managed agents and what they may act as", lists the agents. An agent the estate gave a role of its own, on the project, above it or on a service account, is `High privilege` like any other and is in both reports. Every agent is still named on each account it may act as. `GCP_Public_Access` is `Public` on an account everyone (`allUsers`, `allAuthenticatedUsers`) may act as and on a project where everyone holds a role, with the grant in `Identity_High_Privilege`; `Not public`; or `Not reported` when the grants were not read whole. The broadcast "Service account or project open to everyone" fires on `Public`, as often as the one for a default account with Owner. `GCP_Default_Service_Account` is `Default account with Editor`, `Default account with Owner`, `Default account`, `Not a default account` or `Not reported`; `GCP_Resource_Link_Status` is `Linked`, `Linked, some by the documented default` (a Cloud Run service or job or a Cloud Function that names no account runs as the default account Google documents, and `GCP_Used_By` marks it `default account, not stated by the resource`), `Partly linked`, `Found, no reference type`, `Not in inventory`, `Google Cloud source not read this run`, `No resources run as it` or `Not reported`; `GCP_Key_Age_Status` is `Within 90 days`, `Older than 90 days`, `No user-managed keys` or `Not reported`; `Identity_Ownership` is `Owned` when a dog-tag names an application, `Owned by several applications` when the account states none and the resources that run as it name several, `No owner`, or `Not applicable` for an account of another project or of Google; `Identity_Privilege` is `High privilege` for a role the rule file names (`roles/owner`, `roles/editor`, `roles/compute.osAdminLogin`, `roles/secretmanager.secretAccessor`), a predefined role whose ID ends in `admin` or `owner`, a role that may grant access or act as a service account, a custom role whose permissions do either or write to three services or more, held on the project, a folder or the organisation, and for an account that may act as a high one, with the reasons in `Identity_High_Privilege`, which also says `Anyone may act as this account` where a policy lets everyone; `Broad read`; `Standard`, which says only that no rule matched; `No permissions`; or `Not reported` when a folder or the organisation could not be searched, what the roles allow could not be read, a custom role's definition was not returned, or members that are not read (a group, the holders of a basic role on another project, a member of an unknown kind) hold a higher class of role, and nothing found is high. `Identity_Activity` is `Not reported` unless `feature.gcp_identity_activity.enabled` is on and Policy Analyzer answers; `No sign-in recorded` is said only where Google observed the account for at least ninety days |
| Oracle Cloud identity (ADR 0056) | On Oracle Cloud identity components, the fifteen `Identity_*` fields above, so the report "Expiring Application Credentials" lists them beside the other clouds' identities, no `Entra_*` field, and sixteen of their own. `Identity_Kind` is `OCI user`, `OCI group`, `OCI dynamic group` or `OCI policy`. On an `OCI User`: `OCI_Identity_MFA` (`MFA enabled`, `MFA not activated` when the Identity API's flag says no factor it knows of is activated, which does not say whether a sign-on policy demands one, `Not applicable` for a user who may not sign in to the console with a password, `Not reported` for a federated user or a record without the answer), `OCI_Identity_Credential_Rotation` (`Current`, `Rotation due` when an active credential is older than 90 days, `No credentials`, `Not reported`), `OCI_Identity_Oldest_Credential` (date), `OCI_Identity_Inactive_Credentials` and `OCI_Identity_Groups`. On an `OCI Group`: `OCI_Identity_Member_Count`. On an `OCI Dynamic Group`: `OCI_Identity_Matching_Rule`, `OCI_Identity_Rule_Resolution` (`Resolved` only when every subscribed region was searched whole and the policies show the reader to see every resource, `Resolved in part` when resources were found and there may be more, `Not resolved` for a rule that names a tag, uses `!=`, nests a group or is malformed, `Not reported` when the rule, a region or a type it names could not be read), `OCI_Identity_Matched_Count`, written only with `Resolved`, and `OCI_Identity_Matched_Resources`, the OCIDs of the resources the rule admits among those the reader's search returns, `OCI_Identity_Resource_Link_Status` (`Linked`, `Partly linked`, `Found, no reference type`, `Not in inventory`, `OCI source not read this run`, `No resources admitted`, `Rule not resolved` or `Not reported`), which says whether the group is linked to those resources' components in the OCI workspace, and `OCI_Identity_Resource_Applications`, the applications the linked resources' dog-tags name. On an `OCI Policy`: `OCI_Identity_Compartment`. On an `OCI Identity Domain`: `OCI_Identity_Domain_Type`, `OCI_Identity_Domain_License` and `OCI_Identity_Coverage` (`Read` for the default domain, `Not reported` for any other). On Oracle Cloud identities `Identity_Ownership` is read from an owner tag or a dog-tag, `Identity_Credential_Status` of a dynamic group is `Managed by Oracle Cloud`, and `Identity_Privilege` is read from the policy statements that name the identity. A user is named as the console names it, without its address, or by `OCI user` and the start of a digest of its OCID (`OCI user 4f2a9c1b07d3`) with `feature.identity_hide_names.enabled` on; its description carries `Identity key:` and a longer cut of that digest, by which the sync finds the component and renames it in place when the name changes. A dynamic group, a policy or an identity domain the reader could not list this run is kept from the last read that listed it, however many there are, with `Not read since <date>` in its description; where that read is lost the component Ardoq holds is kept and says the same, with `an unknown date` when the day is not known. Should two users ever share a label, each takes ` (<name of its parent>)` and, where that is still not its own, ` [<eight characters of a digest of its ID>]`, as any two nodes of one name do. Wanted only with `connector.oci_identity.enabled` on. No key, token, fingerprint, credential identifier or address is kept |
| Lucidchart designs (ADR 0065) | On a shape or group at a C4 level in the `lucidchart` workspace, with `feature.lucidchart_design_workspace.enabled` on: `Design_Kind`, `Design_Technology`, `Design_Relationships`, `Design_Convention_Issues`, `Design_Bound_Provider`, `Design_Bound_Resource`, `Design_Running_Status`, `Design_Running_Components`. `Design_Running_Status` is `Running`, `Not running`, `Not observable` (a running source of the run was not read) or `No dog-tag or binding`. On the `Design Consistency` record and the `Design Finding` records beneath it: `Design_Finding_Kind`, `Design_Finding_Subject`, `Design_Finding_Counterpart`, `Design_Finding_Detail`, `Design_Comparison_Status`. `Design_Finding_Kind` is `Designed, not running`, `Running, not designed`, `Relationship designed, not running` or `Relationship running, not designed`. With the flag off the sync owns none of them. |
| Cloud security findings (ADR 0048) | On a resource of Azure, AWS, Google Cloud or Oracle Cloud: `Security_Findings_Status` (`Reported`; `Partly reported` where an AWS region read has no Security Hub, the counts then being those of the regions read and never a clean bill; `Service not enabled` where the cloud answered that its findings service is not enabled or not permitted; `Not reported` where the service did not answer this run), `Security_Findings_Service`, `Security_Findings_Open`, `Security_Findings_Critical`, `Security_Findings_High`, `Security_Findings_Medium`, `Security_Findings_Low`, `Security_Findings_Unknown`, `Security_Highest_Severity`, `Security_Oldest_Open_Finding_Days`. On the cloud's root: `Security_Findings_Unmatched`, and for Azure `Security_Secure_Score_Percent`. On a `Security Finding` component: `Finding_Severity`, `Finding_Status`, `Finding_Standard`, `Finding_Control`, `Finding_First_Seen` (date), `Finding_Last_Seen` (date), `Finding_Age_Days`. In Databricks: the Gold views `vw_security_findings_current` (each critical or high finding with its resource) and `vw_security_finding_counts_current` (each resource's counts), both with `provider`, `resource_source_record_id`, `resource_name`, `resource_type` and `dog_tag_apm`, from the newest whole read of each cloud |
| Network exposure (ADR 0049) | On every Azure, AWS, GCP and OCI resource: `Internet_Exposure` (list: `Internet exposed`, `Not exposed`, `Unknown`), `Exposure_Role` (list), and where it applies `Exposure_Path`, `Exposure_Entry_Points`, `Exposure_Open_Ports`, `Exposure_Source_Range`, `Application_Internet_Exposure` (list) and `Exposure_Application_Criticality`, the business criticality of the resource's application as its ServiceNow Business Application states it in the same run, empty when the run does not hold it. Each cloud workspace also holds the component type `Internet`. Wanted only with `feature.network_exposure.enabled` on. `Not exposed` means it was read and is closed; whatever was not read, or read in part, says `Unknown` |
| Cloud network model (ADR 0060) | On every Azure, AWS, GCP and OCI network resource: `Network_Kind` (list) and, where it applies, `Network_Address_Ranges`, `Network_Name`, `Network_Subnets`, `Network_Subnet_Count`, `Network_Workload_Count`, `Network_Peer_Networks`, `Network_Connection_State` (list), `Network_Peering_Scope` (list), `Network_Environment_Crossing` (list), `Network_Cross_Environment_Peers`, `Network_Route_Table`, `Network_Route_Count`, `Network_Routes`, `Network_Default_Route`, `Network_Gateway_Type` (list), `Network_Rule_Sets`, `Network_Inbound_Rule_Count`, `Network_Outbound_Rule_Count`, `Network_Load_Balancer_Scheme` (list), `Network_Private_Service`, `Network_DNS_Zone_Name`, `Network_DNS_Visibility` (list), `Network_DNS_Record_Count` and `Network_Sharing`; on the root of each tree `Network_Read_Status` (list: `Reported`, `Partly reported`, `Not reported`) and `Network_Unread`. Each cloud workspace also holds the component types `Network`, `Subnet`, `Route Table`, `Network Peering`, `Network Gateway`, `Transit Hub`, `Private Endpoint` and `DNS Zone`, and the reference types `Located In`, `Peers With`, `Attached To`, `Routes Through` and `Governed By`. Wanted only with `feature.cloud_network_model.enabled` on. A workload count of zero means no resource the inventory lists sits there; only a root that says `Reported` holds a whole model. **On the first run with the flag on, every network, subnet, route table, peering, gateway, transit hub, private endpoint and DNS zone already in the Azure, Google Cloud and OCI workspaces changes to its new component type, and the AWS and Azure workspaces gain components.** A retyped component stays the same component, with its ID, references and history; a report, viewpoint or survey that selects it by its old type must be changed to select the new one before the flag is switched on in an environment people read. Add the eight component types to each cloud workspace before the flag: until a workspace holds them its components keep the type they had. AWS had no network component (Cloud Control lists none), so each VPC, subnet, route table, peering, gateway, endpoint, security group, network ACL, hosted zone, firewall and transit gateway attachment is new, named by its identifier and never by its `Name` tag; Azure gains each subnet as a component beside its virtual network, under the same parent. When an AWS listing is refused or cut at its bound, the components already in Ardoq of that type are kept and marked as not read, not orphaned |
| Architecture scorecards (ADR 0050) | On an application's scorecard: `WAF_Reliability_Score`, `WAF_Security_Score`, `WAF_Cost_Optimization_Score`, `WAF_Operational_Excellence_Score`, `WAF_Performance_Efficiency_Score`, `WAF_Overall_Score`, `NIST_Prevent_Or_Avoid_Score`, `NIST_Prepare_Score`, `NIST_Continue_Score`, `NIST_Constrain_Score`, `NIST_Reconstitute_Score`, `NIST_Understand_Score`, `NIST_Transform_Score`, `NIST_Re_Architect_Score`, `NIST_Overall_Score`, `WAF_Pillars_Not_Assessed`, `NIST_Objectives_Not_Assessed`, `NIST_Techniques_Evidenced`, `Scorecard_Rules_Passed`, `Scorecard_Rules_Failed`, `Scorecard_Rules_Not_Assessed`, `Scorecard_Assessed_Percent`, `Scorecard_Resources`, `Scorecard_Failed_Rules`, `Scorecard_Scored_At`. On a finding: `Scorecard_Rule_Id`, `Scorecard_WAF_Pillar`, `Scorecard_NIST_Technique`, `Scorecard_NIST_Objectives`, `Scorecard_Rule_Weight`, `Scorecard_Failing_Resources`, `Scorecard_Assessed_Resources`, `Scorecard_Failing_Sample`, `Scorecard_Remediation` |
| Kubernetes cluster footing (ADR 0052) | On a `Kubernetes Cluster` only, and only with `feature.kubernetes_cloud_links.enabled` on: `Kubernetes_Version`, `Kubernetes_Distribution`, `Kubernetes_Node_Pools`, `Kubernetes_Kubelet_Versions`, `Kubernetes_Node_OS_Images`, `Kubernetes_Node_Architectures`, `Kubernetes_Node_Instance_Types`, `Kubernetes_Cloud_Provider`, `Kubernetes_Cloud_Cluster_Name` (the managed cluster's own name at its provider), `Kubernetes_Cloud_Nodes_Linked` and `Kubernetes_Cloud_Nodes_Total` (numbers: the nodes whose instance is linked, of the nodes that name an instance of the provider) and `Kubernetes_Cloud_Link_Status`: `Linked` (the managed cluster was confirmed, every node names an instance, each was found and a reference type is set), `Partly linked` (confirmed, and some were found, or some nodes name no instance, or the cluster has more nodes than the 500 instance IDs it names, or nodes of another provider), `Linked on the nodes' word` (the instances are no managed cluster's: they are linked, and nothing but the nodes' own word ties the cluster to them), `Not confirmed` (the instances are a managed cluster's and the inventory does not show the cluster read to be that one: nothing is linked), `Found, no reference type` (instances were found and `KUBERNETES_CLOUD_REFERENCE_TYPE` is not set), `Not in inventory` or `Provider not read this run`. A cluster that reads `Not confirmed` was read from a server the cloud does not hold for the managed cluster its nodes' instances belong to: check the `server` of its entry in `KUBERNETES_CLUSTERS` against the cluster's endpoint at its provider before anything else. The status is what the run's inventory held when the tree was pushed and what the run set out to link; it does not say Ardoq accepted the references. The fields are the feature's own, shared with no other source, and each is read from the cluster's `kubernetes_cluster` field alone, so no tag or label on another resource fills one |
| Name normalisation (ADR 0059) | On a ServiceNow `Business Application`, `Technology Product Model` and `Discovered Software`, and only with `feature.entrio_name_normalisation.enabled` on: `Normalised_Vendor_Name` and `Normalised_Product_Name` (what Entrio or the override file gives; the component keeps its own name), `Name_Match_Status`: `Matched`, `No match` (the name was in a file for Entrio and its answer holds none, which is expected of an application built in house), `Sent` (in a file, no answer read yet), `Not sent` (not in a file: its kind may not leave, or no file is written), `Stale` (Entrio has not confirmed the answer for 90 days; the names stay and no correction is planned) or `Not reported` (nothing is known of the name, or, with `Ambiguous: the name as sent is also the name of another record` in `Name_Match_Reason`, the name is longer than 256 characters and is the same text as another record's once both are cut: neither is given the answer, an override written for that text or a correction, until one of the two names is changed in ServiceNow; an override written under the first 256 characters of one name, where those tell the two apart, is applied to that record alone, ADR 0068); `Name_Match_Reason` (Entrio's words, such as `M&A` or `Rebranding`), `Name_Match_Source` (`Entrio` or `Override`), `Entrio_ID`, and `Name_Correction`: `None`, `Pending` (the names differ from ServiceNow's and its own fields do not hold them), `Written`, `Not held` (the values were sent and the record's fields do not hold them: look at the transform map, or the fields were emptied since and are not filled again) or `Refused` (ServiceNow did not take the import row: a status other than updated, or an error of its own for that row), with `Name_Correction_Reason` (why, for the last two, and for a `None` whose value was not fit to send: one that starts as a formula, holds `<` or `>` or a hidden character) and `Name_Correction_Runs` (the runs it has waited). A record is corrected only when it was read from the application or product table, and never while Entrio holds more than one answer for its name. Also `Name_Answered_On`, `Previous_Normalised_Vendor_Name` and `Previous_Normalised_Product_Name` (the answer before it last changed), `Name_Match_Candidates` (over 1, Entrio holds more than one answer) and `Vendor_Name_Comparison` (`Agree` or `Differ`: an override against Entrio, or Entrio against Software Asset Management). On a technology product Entrio holds a version for: `Entrio_Release_Date`, `Entrio_End_Of_Support_Date`, `Entrio_End_Of_Life_Date`, `Entrio_Domain`, `Entrio_Lifecycle_Note`, `End_Of_Life_Date_Source` and `End_Of_Support_Date_Source` (`ServiceNow` or `Entrio`; Entrio's date fills one only where ServiceNow states none) and `Lifecycle_Date_Comparison`. On a `Discovered Software` (one for each publisher and product Software Asset Management discovered, with `feature.servicenow_sam.enabled` on): `Discovery_Model_Count`, `Discovery_Version_Count`, `SAM_Normalisation` (`Normalised`, `Partly normalised`, `Not normalised`), `SAM_Publisher_Name` and `SAM_Product_Name`; it is never corrected in ServiceNow. On an application also `Application_Sourcing`: `In-House` where ServiceNow's application type is Homegrown, else the type's label, else `Not reported`. With `feature.entrio_vendor_profile.enabled` also `Vendor_HQ_Location`, `Vendor_Categories`, `Vendor_Hosting_Models`, `Vendor_Cloud_Providers`, `Vendor_Taxonomy`, `Vendor_Latest_Event_Type` and `Vendor_Latest_Event_Date` of its vendor, `Product_Hosting_Model`, `Product_Cloud_Providers`, `Product_Categories` and `Product_Taxonomy` where the record is one of the vendor's solutions, and a `CMDB Vendor` component for each vendor with the vendor's, `Vendor_Website`, `Vendor_Asset_Types`, `Vendor_Engagement`, `Vendor_Application_Count`, `Vendor_Product_Count` and `Vendor_Discovered_Software_Count`. Entrio gives no confidence, parent company or rating, so none is shown. Reports: Name Normalisation Status, In-House Applications, Unmatched Names, Name Corrections Pending, Name Corrections Refused, Name Corrections Not Held, Vendor Concentration, Vendor Name Differences, Unnormalised Discovered Software, Lifecycle Dates From Entrio, Lifecycle Date Differences, Product Hosting and Category; viewpoint Application to Vendor. |
| OpenShift platform (ADR 0063) | Only with `feature.kubernetes_openshift.enabled` on, and only on a cluster that serves OpenShift's API groups. On the `Kubernetes Cluster`: `OpenShift_Version`, `OpenShift_Update_Channel`, `OpenShift_Update_Available`, `OpenShift_Latest_Available_Update`, `OpenShift_Update_History`, `OpenShift_Cluster_ID`, `OpenShift_Infrastructure_Platform`, `OpenShift_Infrastructure_Name`, `OpenShift_Control_Plane_Topology`, `OpenShift_Infrastructure_Topology`, `OpenShift_Operator_Health`, `OpenShift_Cluster_Operators`, `OpenShift_Degraded_Operators`, `OpenShift_Unavailable_Operators`, `OpenShift_Machine_Sets`, `OpenShift_Machines_Desired`, `OpenShift_Machines_Ready`, `OpenShift_Machine_Config_Pools`, `OpenShift_Degraded_Machine_Config_Pools`, `OpenShift_Image_Registry_State`, `OpenShift_Registry_Internal_Hostname`, `OpenShift_Registry_External_Hostnames`, `OpenShift_Registries_Allowed`, `OpenShift_Registries_Blocked`, `OpenShift_Registries_Insecure`, `OpenShift_Installed_Operators`, `OpenShift_Managed_Service`. `OpenShift_Operator_Health` is `Healthy`, or `Degraded` where a cluster operator is degraded or not available; `OpenShift_Machine_Sets` and `OpenShift_Machine_Config_Pools` say `Hosted control plane` where the control plane topology is `External`; `OpenShift_Managed_Service` is `Azure Red Hat OpenShift`, `Red Hat OpenShift Service on AWS` on Red Hat's own record, `Red Hat OpenShift Service on AWS (by instance tags)` where only its instances' tags say so, every instance its nodes name having been found, or `Not confirmed`; `OpenShift_Installed_Operators` is how many operators the cluster has, ending `(truncated)` where more were found than the 500 kept; those beyond the 500 are neither shown nor removed. On a `Namespace` that is a project (the requester is the user name of the person who asked for the project, so treat it as a person's name): `OpenShift_Project_Display_Name`, `OpenShift_Project_Requester`. On an `Ingress` that is a route: `OpenShift_Route_Host`, `OpenShift_Route_Path`, `OpenShift_Route_TLS_Termination`, `OpenShift_Route_Insecure_Traffic`, `OpenShift_Route_Target_Services`, `OpenShift_Route_Admission`; `OpenShift_Route_TLS_Termination` is `edge`, `passthrough`, `reencrypt` or `None`, and the host is a hostname, to be handled as one. On an `Installed Operator`: `OpenShift_Operator_Package`, `OpenShift_Operator_Display_Name`, `OpenShift_Operator_Version`, `OpenShift_Operator_Channel`, `OpenShift_Operator_Catalog_Source`, `OpenShift_Operator_Approval`, `OpenShift_Operator_Installed_CSV`, `OpenShift_Operator_Phase`, `OpenShift_Operator_Subscription_State`. On the `Infrastructure CI` of the `azure` workspace that is an Azure Red Hat OpenShift cluster, with or without hosted control planes (a hosted cluster has no master size; its worker profiles, worker count and encryption at host are summed from its node pools, a pool that scales says its range, such as `2 to 6 autoscaled`, and leaves the cluster without a worker count; a classic cluster's worker profiles and count are read from Azure's read-only `workerProfilesStatus`, and from the profiles it was created with where that holds none): `ARO_Version`, `ARO_Provisioning_State`, `ARO_API_Server_Visibility`, `ARO_Ingress_Visibility`, `ARO_Master_VM_Size`, `ARO_Worker_Profiles`, `ARO_Worker_Count`, `ARO_Pod_CIDR`, `ARO_Service_CIDR`, `ARO_Outbound_Type`, `ARO_FIPS_Validated_Modules`, `ARO_Encryption_At_Host`. A field whose API the cluster does not serve, or the reader may not read, says `Not reported`. With `feature.openshift_cluster_manager.enabled` also on, on the `Kubernetes Cluster` Red Hat's cluster manager lists as a Red Hat OpenShift Service on AWS cluster: `OpenShift_Cluster_Manager_Record` (`Found`, `Not listed`, `Listed at another address`, `Claimed by more than one cluster` or `Not reported`), `ROSA_Cluster_Manager_ID`, `ROSA_Cluster_Name`, `ROSA_State`, `ROSA_Version`, `ROSA_Channel_Group`, `ROSA_Available_Upgrades`, `ROSA_Region`, `ROSA_AWS_Account_ID`, `ROSA_Control_Plane`, `ROSA_API_Listening`, `ROSA_Ingress_Listening`, `ROSA_Private_Link`, `ROSA_Multi_AZ`, `ROSA_FIPS`, `ROSA_Worker_Pools`, `ROSA_Worker_Count` and `ROSA_Limited_Support_Reasons`. `ROSA_AWS_Account_ID` holds an AWS account ID and `ROSA_Cluster_Name` the name the cluster was created with. |
| VMware platform properties (ADR 0053) | On a VMware virtual machine: `VMware_Firmware`, `VMware_Secure_Boot`, `VMware_Virtual_TPM`, `VMware_Encryption`, and with the state links on as well `VMware_Managed_By_Code`, `VMware_Terraform_Workspace`, `VMware_Terraform_Address`. On a host: `VMware_Maintenance_Mode`, `VMware_ESXi_Version`, `VMware_ESXi_Build`, `VMware_ESXi_Version_Status`. On a host, a cluster and a datastore: `VMware_vSAN`. Each status says `Not reported` where vCenter did not answer |
| VMware guest inventory from Azure Migrate (ADR 0064) | Only with `feature.vmware_azure_migrate.enabled` on. On every VMware component: `VMware_Discovery_Source` (`vCenter`, `Azure Migrate` or `vCenter and Azure Migrate`). On a datacenter: `VMware_vCenter`, `VMware_vCenter_Version`. On a virtual machine: `VMware_vCenter`, `VMware_Guest_OS_Version`, `VMware_OS_Support_Status`, `VMware_OS_Support_End_Date`, `VMware_Guest_FQDN`, `VMware_IP_Addresses`, `VMware_Tools_Status`, `VMware_Disk_Count`, `VMware_Disk_Capacity_GB`, `VMware_NIC_Count`, `VMware_Installed_Software_Count`, `VMware_Server_Software`, `VMware_SQL_Instance_Count`, `VMware_Web_App_Count`, `VMware_Guest_Discovery_Time`. On a SQL Server instance: `VMware_SQL_Edition`, `VMware_SQL_Version`, `VMware_SQL_Support_Status`, `VMware_SQL_Database_Count`, `VMware_SQL_High_Availability`. On a SQL Server database: `VMware_SQL_Database_Size_MB`, `VMware_SQL_Compatibility_Level`, `VMware_SQL_Database_Status`. On a web application: `VMware_Web_Server_Type`, `VMware_Web_Server`, `VMware_Web_Bindings`, `VMware_Web_Frameworks`. A count whose listing was not read is empty, never zero; they are corrected in the guest or in Azure Migrate, never in Ardoq |
| VMware server dependencies from Azure Migrate (ADR 0064) | Only with `feature.vmware_azure_migrate_dependencies.enabled` on as well. On a virtual machine: `VMware_Dependency_Status` (`Reported` or `Not reported`), `VMware_Dependency_Last_Read` (only on a machine whose own calls this run could not read, as one whose export was not read or whose analysis is off, and which shows what was last read of it: the day of the oldest read the fields shown join, which hold what was read that day and what every read since has added), and when reported or shown as last read `VMware_Dependency_Outbound_Count`, `VMware_Dependency_Inbound_Count`, `VMware_Dependency_External_Count`, `VMware_Dependency_Cross_Datacenter_Count`, `VMware_Dependency_Targets`, `VMware_Dependency_Ports`, `VMware_Dependency_Processes`, `VMware_Dependency_Destination_Addresses` and `VMware_Dependency_Source_Addresses`, the last two holding IP addresses outside the estate. They say what Azure Migrate saw in 30 days: a call made less often is absent, and `Not reported` is never a machine that calls nothing. The counts and lists are those of the last export read; on a machine that carries `VMware_Dependency_Last_Read` they are counted from the calls last read of it joined by those its peers reported since, each machine or address once, so they say what its references and its rows of `vw_vmware_dependencies_current` say. The references of the dependency map, of the type `Depends On` unless `VMWARE_DEPENDENCY_REFERENCE_TYPE` names another, follow the exports too: a reference the sync wrote leaves Ardoq after two whole reads in a row that do not list its pair, the first adding `Not stated since <day>` to its description, while one drawn by hand stays; a server whose dependency analysis is off keeps the references last kept of it with those its peers report, and a reference to a server Azure Migrate no longer discovers is kept as last kept, counted in its caller's counts and lists as a call to that server, not as one to an outside address, with the day it was last read in the row's `last_read` in `vw_vmware_dependencies_current`. A row names the server its own site discovered before one another site discovered by the same name or private address |
| Runtime binding | `Runtime_Provider`, `Runtime_Resource_ID`, `Runtime_Resource_Name`, `Runtime_Region` |
| Risk register | `Risk_Category`, `Risk_Likelihood`, `Risk_Impact`, `Risk_Owner`, `Risk_Review_Cadence`, `Control_References`, `Exception_Reason`, `Exception_Expires`, `Exception_Approved_By` |
| Threat intelligence and threat models | `Exploitation_State`, `Risk_Rating`, `Predicted_Risk_Rating`, `Exploit_Availability`, `TLP`, `Intel_Sources`, `Threat_State`, `Threat_Risk`, `Threat_Priority` |
| Engineering and data quality | `Dependabot_Open_Alerts`, `Dependabot_Highest_Severity`, `Integration_Protocol`, `Data_Quality_Score`, `Data_Quality_Status`, `Missing_Required_Fields` |
| AI (ADR 0030) | `AI_Risk_Tier`, `AI_Approval_Status`, `AI_Model_Family`, `AI_Hosting_Type`, `AI_System_ID`, `AI_Asset_Kind`, `AI_Guardrails_Required` and `AI_Human_In_The_Loop` (checkboxes), `Declared_AIGF_Controls` |
| Hardware assets, HAM (ADR 0032) | `Asset_Tag`, `Asset_Lifecycle_State`, `Warranty_Expiration_Date`, `Lease_End_Date`, `Model_Number`; with HAM or SAM, `End_Of_Extended_Support_Date` |
| Software licences, SAM (ADR 0032) | `Installed_Software_Count`, `EOL_Software`, `Entitlement_ID`, `License_Number`, `License_Metric`, `License_Cost`, `Purchase_Date`, `Purchased_Rights`, `License_Compliance_Status`, `Unlicensed_Installs`, `True_Up_Cost`, `Reclamation_Savings`, `Subscription_Count`, `Shadow_AI_Candidate` (no licence key is read or written) |
| Vulnerability Response, VR (ADR 0032) | `VR_Open_VIT_Count`, `VR_Critical_VIT_Count`, `VR_High_VIT_Count`, `VR_Max_Risk_Score`, `VR_Overdue_SLA_Count`, `VR_Deferred_VIT_Count`, `VR_Expired_Deferral_Count`, `VR_Open_Task_Count`, `VR_Remediation_Status`, `VR_Scanner_Sources` |
| Placement and rotation (ADR 0033) | `Active_State`, `Hosting_Site`, `Hosting_Unit` on a resource; `Active_Sites`, `Active_Hosts`, `Last_Rotation_At`, `Rotation_Compliance_Status`, `Days_Since_Last_Rotation` on a Business Application and a declared software system, from the compliance view as the last canonical run left it. What of this is still to be verified on a live system is listed in Runbook 31 and ADR 0033 |
| Business architecture (ADR 0046) | On a Business Capability: `Business_Capability_ID`, `Capability_Level` (`L1`, `L2`, `L3`), `Capability_Parent`, `Capability_Delivery_Model`, `Capability_Executing_Entities`, `Capability_Application_Count`, `Capability_Stage_Count`, `Capability_Value_Streams`. On a Value Stream: `Value_Stream_ID`, `Value_Stream_Trigger`, `Value_Stream_Value_Delivered`, `Value_Stream_Client_Segment`, `Value_Stream_Stage_Count`. On a Value Stream and each of its stages: `Value_Stream_Type`. On a Value Stream Stage: `Value_Stream_Stage_ID`, `Value_Stream`, `Stage_Sequence`, `Stage_Execution_Type`, `Stage_Participating_Entities`, `Stage_Capability_Count`. On all three: `Business_Description` |
| Architecture decisions (ADR 0084) | On a ServiceNow `Architecture Decision`, and only with `feature.servicenow_architecture_decisions.enabled` on: `Decision_State` (`Draft`, `Submitted`, `In process`, `Approved`, `Approved, not current`, `Rejected`, the instance's own word for any other, or `Not reported` where the version was not returned, which is never approved) and `Decision_Version`, both of the approved version, or of the newest where none is approved; `Decision_Newer_Version` and `Decision_Newer_State` where a later one is under way; `Decision_Document_State`, the state of the artifact itself; `Decision_Category`; and `Decision_Address`, which opens it in ServiceNow |
| Posture the sync works out | `Drift_Status`, `Drift_Summary`, `Dog_Tag_Status`, `AI_Governance_Posture`; with HAM or SAM, `Lifecycle_Posture`; with VR, `VR_Exposure_Posture` |

The four posture fields are set by the sync on each run, from what the run itself
found (`src/ardoq_sync/sync/posture.py`): `Drift_Status` is one of `In Sync`,
`Phantom`, `Configuration Drift`, `Resiliency Drift` and `Not Observable`, with
`Drift_Summary` saying why in at most 500 characters; `Dog_Tag_Status` is
`Valid`, `Missing` or `Malformed`; `AI_Governance_Posture` is `Governed`,
`Shadow AI Candidate`, `Unapproved AI` or `High Risk Review`. A cloud AI product
is a shadow AI candidate only in a run whose ServiceNow tree holds AI records and
none of them is bound to it; a run without that inventory empties the field until
the next run that has it. `Lifecycle_Posture` is `Supported`, `Approaching End of
Support` (within 180 days), `Past End of Support`, `Past End of Life` or
`Disposed`, from a node's own end-of-life and end-of-support dates and asset
state; `VR_Exposure_Posture` is `Clean`, `Managed Within SLA`, `SLA Breached`,
`Deferred Risk` or `Critical Unpatched Exposure` (a critical item on a product or
hardware whose vendor support has ended, for which no patch will come), from its
remediation status. A product's fields are required, and its posture written, only
where that product's flag is on. Like every field the sync owns, an edit to them is
overwritten on the next sync.

### 3.3 Which reference types belong to whom

| Reference type | Owned by | May an architect draw it by hand? |
|---|---|---|
| `Contains`, `Connects` | The tree push, from parents and connections | Yes, but it is never removed by the sync; prefer declaring it at the source |
| `ConformsTo` | The tree push, from `implementsPattern` | No: declare `implementsPattern` in Git |
| Threat intelligence `affects`, `targets`, `uses` | The enricher | No |
| The seven managed numeric types | The link reconcilers | **Never**: it is deleted on the next sync |
| Any other type (in the 15th workspace, for example) | People | Yes |

### 3.4 Canonical survivorship: who wins each attribute

Ardoq shows each source's own view in its own workspace. The canonical model in
Unity Catalog merges them: one enterprise entity per real-world element, each
attribute taken from the most trusted source that has a value, with
`_attr_provenance` naming that source, `DEFAULT_POLICY` for a default (an
`UNSPECIFIED` criticality, an `UNCLASSIFIED` sensitivity) or `NONE`. The
defaults are `DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY` in
`src/ardoq_sync/registries.py`; operators override one attribute at a time
through `CANONICAL_SURVIVORSHIP_REGISTRY`.

| Attribute | Most trusted first | Why |
|---|---|---|
| `canonical_name` | Entrio, ArchitectureAsCode, ServiceNow, Collibra, IriusRisk, GitHub, IBM_ACE, IBM_B2BI, Ansible, Azure, AWS, GCP, OCI, VMware, Lucidchart | Business names before technical ones; a drawing's last |
| `entity_type`, `region` | The clouds and VMware, Ansible, IBM_ACE, IBM_B2BI, ArchitectureAsCode (then ServiceNow, GitHub, Collibra, IriusRisk, Entrio for `entity_type`) | What runs is what the platform reports |
| `c4_level` | ArchitectureAsCode, Lucidchart | Git declares C4; a drawn shape's level counts only where Git gives none |
| `pattern_id`, `pattern_role`, `pattern_conformance` | ArchitectureAsCode | Only Git declares patterns |
| `owner_email` | ArchitectureAsCode, ServiceNow, Entrio, Collibra, GitHub, then the clouds, then Lucidchart | A declared owner beats a resource tag |
| `application_criticality` | Entrio, ServiceNow, ArchitectureAsCode, Lucidchart | The portfolio sets criticality |
| `data_sensitivity` | Collibra, ServiceNow, ArchitectureAsCode, Lucidchart | Collibra is the data-governance authority |
| `exploitation_state` | GTI, Sentinel | Threat intelligence reports exploitation; IriusRisk models design-time threats |
| `dog_tag_apm`, `dog_tag_trmp` | ServiceNow, ArchitectureAsCode, Entrio, GitHub, the clouds, Ansible, Collibra, IBM_ACE, IBM_B2BI, Lucidchart | The CMDB issues the keys |
| `csdm_class` | ServiceNow, ArchitectureAsCode, Collibra, GitHub, IBM_ACE, IBM_B2BI, the clouds, Ansible | A declared class before a derived one; `csdm_domain` is derived from the class |
| `csdm_lifecycle_stage`, `csdm_lifecycle_status` | ServiceNow, ArchitectureAsCode | The CMDB owns the life cycle |
| `tbm_cost_pool`, `tbm_tower`, `tbm_sub_tower` | ServiceNow, ArchitectureAsCode, the clouds | TBM placement comes from the CMDB |
| `cost_center` | ServiceNow, Entrio, ArchitectureAsCode, the clouds | Finance placement from the CMDB first |
| `ai_risk_tier`, `ai_approval_status`, `ai_hosting_type` | ServiceNow, ArchitectureAsCode | AI Control Tower records the tier and approval; a declared `aiGovernance` counts only where it gives none (ADR 0030) |
| `ai_model_family` | ServiceNow, ArchitectureAsCode, Azure | As above; an Azure AI account's kind is the last resort |
| `serial_number` | ServiceNow, Ansible | The asset register first; a discovered serial number joins records under `EXACT_NATURAL_KEY` (ADR 0032) |
| `asset_tag`, `asset_lifecycle_state`, `warranty_expiration_date` | ServiceNow | Only Hardware Asset Management holds them |
| `end_of_life_date`, `end_of_support_date` | ServiceNow, ArchitectureAsCode | The model life cycle the CMDB records, then a declared one |
| `license_compliance_status` | ServiceNow | Only Software Asset Management works it out |
| `active_state`, `hosting_site`, `hosting_unit` | The clouds, VMware, Ansible, IBM_ACE, ServiceNow | Where a workload runs is what its platform reports; the CMDB's location is the last resort. Left out of the row hash of `dim_entity`, so a move adds no version (ADR 0033) |
| `rotation_max_interval_days`, `rotation_min_soak_hours` | ArchitectureAsCode | Only a declared `rotation` block sets them (ADR 0033) |
| `vr_remediation_status`, `vr_open_vit_count`, `vr_critical_vit_count`, `vr_overdue_sla_count`, `vr_max_risk_score` | ServiceNow | Only Vulnerability Response holds them; served only to callers with `intel.read` |

### 3.5 Identity: when records become one entity

Identity resolution applies the match rules in priority order
(`DEFAULT_CANONICAL_MATCH_REGISTRY`; override with `CANONICAL_MATCH_REGISTRY`):

| Priority | Rule | Default | Joins |
|---|---|---|---|
| 1 | `EXACT_NATURAL_KEY` | On | Provider IDs, runtime bindings, a Discovery CI's bindings, VMware instance UUIDs, AWX host FQDNs |
| 2 | `EXACT_DOG_TAG` | On | `APMnnnnn` of Business Applications, declared software systems, Collibra systems and Entrio applications; `TRMPnnnnn` of Technology Products and technology standards |
| 3 | `EXACT_CPE` | Off | A record's own CPE |
| 4 | `EXACT_CLEANSED_NAME_TYPE` | On | Cleansed name and type |
| 5 | `CROSS_WORKSPACE_LINK` | Off | Declared repositories and threat models |
| 6 | `FUZZY_NAME_REGION` | Off | Similar names in one type and region |
| 7 | `SINGLETON` | On | Every other record |

A dog-tag on a machine names what it supports, not what it is: fifty virtual
machines tagged `APM00421` are fifty machines. Every other tagged record keeps
its own entity and is related instead: `REALIZED_BY` from the application to
software so tagged, `SUPPORTED_BY` to anything else, and `STANDARDIZED_ON` to
the product. CMDB relationships keep their types (`RUNS_ON`, `DEPENDS_ON`,
`CONTAINS`, `CONSUMES`, `REALIZES`) ([ADR 0022](adr/0022-servicenow-cmdb-dog-tag-and-csdm-alignment.md)).
Data stewards correct identity through `quarantine_items` and
`entity_match_exclusions`, and every merge and split is kept in
`entity_merge_history` ([ADR 0015](adr/0015-canonical-data-model-and-provenance.md),
[Runbook 19](ardoq_sync_runbooks.md#runbook-19-the-canonical-data-model)).

By default each source's record is a component of its own in Ardoq, however the
model matched it. With `feature.merged_record.enabled` on, the records one machine
has in its cloud, VMware, Ansible and ServiceNow share the component in the
workspace of the source that discovers it
([ADR 0086](adr/0086-one-component-for-each-real-thing.md)). Look for a server in
its cloud's workspace then, and read in `Merged_Value_Sources` where to correct a
value: `Survey_Owner_Email: ServiceNow` is corrected in ServiceNow. Draw links to
that component. One you drew to a component that is about to go keeps it, and the
run names it until you have moved the link; field values and tags you added to it
do not move.

---

## 4. Discipline-by-Discipline Architect Playbooks

Each playbook covers the same five things: scope, the daily workflow, the
dog-tag and governance duties, what to look at, and what to bring to the ARB.

### 4.1 Enterprise Architects (EA)

**1. Workspaces and CSDM 5.0 scope.** `servicenow` (Business Applications
`APMnnnnn`, Technology Product Models `TRMPnnnnn`, Business Capabilities,
Business Services and Business Service Offerings), `default` (Entrio),
`architecture` (`01-context/`, the reference pattern library and
`10-standards/technology-catalog.md`, where each standard carries its
`TRMPnnnnn`), the optional 15th Strategy workspace, and
the TBM placement fields `TBM_Tower`, `TBM_Sub_Tower`, `TBM_Cost_Pool` and
`Cost_Center` (with `business_unit` a dimension of `mv_finops_tbm_posture`).
CSDM domains: Foundation, Design and Planning and Service Consumption.

**2. Daily workflow.**
- Portfolio facts (a new application, a retired product, a capability) are
  entered in ServiceNow, never in Ardoq mainline; they reach Ardoq in six hours.
- Options and target states are explored in Ardoq Scenarios (Pattern A).
- Standards and patterns are changed by pull request: a catalogue row in
  `10-standards/` (`approved`, `deprecated` or `prohibited`, with an optional
  CPE, replacement and owner) or a pattern in the library
  (`<library>/<pattern-id>/pattern.json` with roles, relationships and a
  `minimumResiliency` profile; status `draft`, `approved`, `deprecated` or
  `retired`). A change to the library re-checks every solution
  ([Runbook 16](ardoq_sync_runbooks.md#runbook-16-authoring-reference-architecture-patterns-and-investigating-resiliency-drift)).
- Run TIME and 6R rationalisation from the governed measures: criticality and
  risk (`mv_enterprise_risk_posture`), run cost and budget variance
  (`mv_finops_tbm_posture`) and conformance (`mv_pattern_and_resiliency_conformance`).

**3. Dog-tag, policy, lineage and data quality duties.**
- Every Business Application has its `APMnnnnn` and every product its
  `TRMPnnnnn` in ServiceNow, with a valid CSDM life cycle pair (a stage and a
  status, neither `TBD`) and a TBM tower: the completeness check of
  `src/ardoq_sync/sync/node_quality.py` expects `Dog_Tag_APM`,
  `CSDM_Lifecycle_Stage`, `CSDM_Lifecycle_Status` and `TBM_Tower` on an
  application, and `Dog_Tag_TRMP`, `CSDM_Lifecycle_Stage` and `TBM_Tower` on a
  product.
- Each Context element in Git carries its application's `APMnnnnn` in `fields`
  (`dog_tag`), so `EXACT_DOG_TAG` joins the declared system to the ServiceNow
  application.
- Watch `ORPHAN_APM_DOG_TAG` and `ORPHAN_TRMP_DOG_TAG` (a tag naming no active
  application or product) and `DUPLICATE_BUSINESS_KEY` (one key on two records)
  in `vw_data_quality_exceptions`: each is a portfolio defect only the EA can fix.
- Give every catalogued standard its ServiceNow `TRMPnnnnn` in the `trmp` column
  (or key) of `10-standards/`. The connector stamps it as the standard's dog-tag,
  so `EXACT_DOG_TAG` makes the standard and its Technology Product one canonical
  entity. A value that is not `TRMP` and five or more digits, or one two standards
  share, fails the repository's validation in the pull request:

```text
| Name | Status | CPE | Replacement | Owner | TRMP |
|---|---|---|---|---|---|
| PostgreSQL | approved | cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:* | | data-team | TRMP00108 |
```

**4. Dashboards and queries.** ARB pattern conformance and resiliency
scoreboard; policy findings and risk exception expiry; technology radar, lifecycle compliance and unclaimed technology; multi-cloud footprint and technology rationalisation; Tier 1
resiliency, environment parity and platform health; and TBM spend and
bad-data exceptions. In Genie, the `arb` and `business_owner` spaces:

```text
Which reference patterns have the lowest conformance rate?
Which TBM towers carry the most unallocated spend?
Which of my Business Applications spend most over budget?
```

```sql
SELECT tbm_tower, currency_code,
       MEASURE(actual_spend) AS actual_spend,
       MEASURE(budget_variance) AS budget_variance
FROM `<catalog>`.`04_gold_architecture`.mv_finops_tbm_posture
GROUP BY tbm_tower, currency_code
ORDER BY budget_variance DESC
```

**5. ARB duties and executive deliverables.** Owns the pattern library and the
technology catalogue, decides Track 3 exceptions with the ARB chair, and
produces the quarterly rationalisation pack (portfolio by TIME disposition, spend
against budget per tower, conformance trend) for the CIO and CFO.

**6. Business architecture (ADR 0046).** With
`feature.servicenow_business_architecture.enabled` on, the `servicenow`
workspace holds the capability map and the value streams as ServiceNow records
them. Three views are built in Ardoq from the blueprint (UC-18):

- **Business Capability Map**: Business Capability components, nested by the
  `CONTAINS` relationship (a `Connects` reference from a capability to each
  child) or grouped by `Capability_Parent`, with conditional formatting on
  `Capability_Delivery_Model`: one colour for each value the instance uses,
  for example `In-House`, `Joint Execution` and `Partner/JV Orchestrated`.
  `Capability_Level` filters the map to `L1`, `L2` or `L3`.
- **Value Stream to Capability**: from a Value Stream to its Value Stream
  Stages, ordered by `Stage_Sequence`, and from each stage to the capabilities
  that enable it. Format the stages by `Stage_Execution_Type` to see where a
  stream is handed to a partner, and filter or group the streams and their
  stages by `Value_Stream_Type` to set the streams a client starts apart from
  those a regulator starts.
- **Value Stream to Runtime**: the same path carried on, from a capability to
  the Business Applications a CMDB relationship places under it, then over
  `Supported by` to their Application Services and over `Discovered as` to the
  infrastructure that runs them. It needs the two link flags of section 8.

The report "Partner Dependent Capabilities and Stages" lists what another
party delivers or shares: filter it to the delivery models and execution types
that name a partner. "Business Capability Map" and "Value Stream Stages" are
the tables behind the first two views, and a monthly broadcast goes to the
owner of a capability whose `Capability_Application_Count` is 0. The Business
Owner dashboard shows capabilities by delivery model, stages by execution
type and streams and stages by stream type. The values of the delivery model,
the execution type, the stream type and the client segment are the instance's own text; nothing in the sync fixes them.

### 4.2 Solution Architects (SA)

**1. Workspaces and CSDM 5.0 scope.** `architecture` (`01-context/`,
`02-containers/`, `03-components/`, `07-interfaces/`, `08-requirements/`,
`09-decisions/`), linked to `github` (`GitHubRepository`, CSDM SDLC Component,
`Implemented by repository`), `ace` and `b2bi` (integration flows and trading
partners), `iriusrisk` (`Threat-modelled by`), `servicenow` (the Business
Application `APMnnnnn` and its Application Services) and `collibra` (data sets,
Information Objects). CSDM domains: Design and Planning, Build and Integration
and Service Delivery.

**2. Daily workflow.**
- Prototype in an Ardoq Scenario; never merge it into a synced mainline.
- Author the design as strict YAML or JSON in the C4 repository. YAML is read as
  JSON would be: no anchors, aliases, tags or duplicate keys, every object's keys
  closed, so a misspelt key fails with its file, line and column.
- Open the pull request. It must pass the seven policy rules of
  `src/ardoq_sync/architecture/policy_engine.py`:

| Rule (`kind`) | Default severity | Checks |
|---|---|---|
| `c4-structure` | error | Containers sit in a Context; nothing inside an `external` system |
| `naming-standards` | warning | Kebab-case IDs; distinct sibling names |
| `approved-technology` | error | Every technology catalogued in `10-standards/` and not `deprecated` or `prohibited` |
| `interface-security` | error | Partner, public and external elements document authenticated interfaces with a `specPath` |
| `nfr-resiliency` | error | Critical elements deployed on nodes that provide the required capabilities, RTO and RPO |
| `pattern-conformance` | error | Every `implementsPattern` binds its roles, relationships, technologies and resiliency profile |
| `adr-completeness` | warning | Decisions in `09-decisions/` have a MADR status |

  The pull-request gate (`src/ardoq_sync/architecture/pr_policy.py`) also fails
  when the description cites no declared risk ID and has no `No risk impact:`
  line, or when a risk or policy exception has expired; the loader enforces the
  mitigation policy (a `high` or `critical` risk cites a control or an unexpired
  exception). CI checks that generated diagrams are current
  (`python -m ardoq_sync.architecture.diagrams <repository> --out <dir> --check`)
  and, with `INTEL_SNAPSHOT_PATH`, annotates exposure to exploited CVEs.
- Open the generated views in Lucidchart from `11-diagrams/workspace.lucid`, a
  Standard Import package with one page per Mermaid view (import it with
  `product=lucidchart`; [ADR 0026](adr/0026-lucidchart-connector-and-standard-import-diagrams.md)).
  Edit the model in Git, not the imported copy: the package is regenerated and a
  pull request that changes it carries a `No risk impact:` line. To bring a
  drawing's elements into Ardoq instead, give its shapes `c4_level`, owner and
  dog-tag custom data; the Lucidchart connector reads them into `lucidchart`.
  Where Ardoq's own Lucidchart integration draws what Ardoq holds, generate
  with `--no-lucid` and no package is built
  ([ADR 0065](adr/0065-lucidchart-designs-in-a-workspace-of-their-own.md)).
- Draw a design in Lucidchart by
  [the conventions below](#drawing-a-design-in-lucidchart) and the sync
  compares it with what runs.
- Remediate any GTI or Sentinel exploited CVE (`Wide` or `Confirmed`) on a
  declared technology before merge, or record a time-boxed exception.
- After merge, check the next sync: no `not in target workspace metamodel`
  warning, links created, `phantom` drift for what is not yet built.

**3. Dog-tag, policy, lineage and data quality duties.** Put the `APMnnnnn` (and
`TRMPnnnnn` where one product implements the element) in each element's
`fields`; declare `repositories`, `threatModelComponents` and `runtime`; keep
the GitHub repository topic `dog-tag-apmnnnnn` aligned; and map every interface
that carries `RESTRICTED` or `SECRET` data to its Collibra data set. A Container
tagged with an application's `APMnnnnn` is related to it by `REALIZED_BY` in
the canonical model, not merged into it.

For an element that is an AI system, declare `aiGovernance` (in a CALM source,
the decorator `ardoq-sync/ai-governance`): its risk tier and approval status,
whether guardrails and a human in the loop are required, the datasets it is
grounded on and the MCP servers it calls. The `ai-governance` policy rule then
checks, in the pull request and offline, that a High or Unacceptable system or
one exposed outside the organisation requires guardrails, that a High or
Unacceptable one keeps a human in the loop, that no Unacceptable system is
Approved, that every MCP server is authenticated, that the nodes hosting the
system and its datasets are encrypted at rest and monitored, and that an
external system is grounded on no `RESTRICTED` or `SECRET` dataset. Each
violation names the FINOS AIGF mitigations it gives evidence for
(`aigfControlIds`, ADR 0030,
[Architecture as code](architecture_as_code.md)). A mitigation a model only
cites is declared, not checked: it appears under `declaredAigfControlIds`.

**4. Dashboards and queries.** End-to-end C4 traceability
viewpoint; vulnerability and active exploit exposure; threat model and countermeasure backlog; and attestation survey and
broadcast campaign. In Genie, the `product_owner` and `arb` spaces:

```text
What does my software system contain, level by level?
Which components of my system are exposed to actively exploited vulnerabilities?
Which of my containers do not conform to their reference pattern?
```

**5. ARB duties and executive deliverables.** Presents Track 2 designs with the
Scenario, the pull request and its gate results side by side; owns the
`phantom` drift burndown after approval; and reports pattern conformance and
exposure of the solution to the product owner.

#### Start here: the C4 design kit

The quickest way to draw a design the sync can compare is to start from the
kit: a Lucidchart document of ready-made shapes that already carry the custom
data fields described below
([`examples/lucid-design-kit`](../examples/lucid-design-kit/README.md),
[ADR 0065](adr/0065-lucidchart-designs-in-a-workspace-of-their-own.md)).

1. **Import it once.** Someone with a Lucid API key or token that may create
   documents (`DocumentEdit`; the sync's read-only key may not) imports
   `c4-design-kit.lucid` as a new document:
   ```bash
   curl https://api.lucid.co/documents \
     --header "Authorization: Bearer $LUCID_TOKEN" \
     --header 'Lucid-Api-Version: 1' \
     --form 'file=@examples/lucid-design-kit/c4-design-kit.lucid;type=x-application/vnd.lucid.standardImport' \
     --form 'title=C4 design kit' \
     --form 'product=lucidchart'
   ```
   Lucid imports a Standard Import package as a document, not as a shape
   library, so the kit is a document.
2. **Share it** with the architects, view only, so nobody draws in the kit
   itself. The sync's integration user needs no access to it. Should the kit
   reach that user anyway, the sync knows it by a marker on each of its pages
   and reads no design from it: the run logs `Skipped 1 Lucidchart
   document(s) that are the C4 design kit itself` and the consistency record
   says so. The marker counts only with the value the kit was generated
   with, and belongs to the kit's pages, not to its shapes, so a
   shape copied into your own document is read like any other. For the same
   reason, draw in a document of your own and not in a copy of the kit: a
   duplicated kit page keeps the marker.
3. **Copy what you need.** Open the kit beside your design and copy shapes
   across, and look at the first one's Data panel to see that its fields came
   with it. The pages are "C4 model"
   (person, software system, external system, application, service, database,
   storage, component, code element, deployment node, infrastructure node),
   "Networking" (network, subnet, gateway, firewall, load balancer, DNS,
   private link) and "Cloud integrations" (integration, API, queue, topic,
   event stream, container platform, compute).
4. **Fill in the shape.** Replace its text with the element's name. In the
   Data panel, `c4_level` and `design_kind` are already set; type the
   application's or product's key into `dog_tag`, and optionally
   `technology`, or `provider` with `resource_id` when the shape stands for
   one discovered resource. Leave what you do not need empty.
5. **Draw the lines** from the element that uses to the element that is used,
   and write on each what it does.

You may also add the kit's shapes to a custom shape library of your own in
Lucidchart (right-click a shape, More actions, Add to custom shape library) and
share the library with your team on a Team or Enterprise account. Lucid's
documentation does not say whether a shape saved to a library keeps its custom
data, so check one shape's Data panel after dragging it from the library before
relying on it. A shape library that installs for a whole account is a Lucid
extension published through Lucid's marketplace, which this kit is not.

The kit is generated from one data file and every one of its shapes is read
through the connector in the tests, so the kit and the conventions cannot
drift apart. It has not yet been imported into a Lucid account
([what is unverified](testing.md)).

#### Drawing a design in Lucidchart

With `feature.lucidchart_design_workspace.enabled` on, the `lucidchart`
workspace holds designs only, and no other source writes to it
([ADR 0065](adr/0065-lucidchart-designs-in-a-workspace-of-their-own.md)). Ardoq's other workspaces say
what runs. The sync reads every document the integration user's API key can
see, so share a design with that user to have it compared, and keep sketches
that are not designs out of its reach or leave their shapes unmarked.

Mark each shape or group that is part of the design in its custom data. A shape
from [the kit](#start-here-the-c4-design-kit) has the fields already. On any
other shape:

1. Click the shape first. With nothing selected the Data panel shows the page,
   and a field added there marks no shape.
2. Write the element's name in the shape.
3. In the Data panel add a field, with the key in the box for the name and the
   value in the box for the value: `c4_level` in the first and `Context` in the
   second, not `c4_level = Context` in one.

Keys are read without regard to case, spaces, `_` or `-`.

| Key | Value | Needed |
|---|---|---|
| `c4_level` | `Context`, `Container`, `Component`, `Code`, `DeploymentNode` or `InfrastructureNode` | Always: without it a shape is a drawing, not a design element |
| `dog_tag` | The `APMnnnnn` of the application or the `TRMPnnnnn` of the technology product the shape designs, as on any tagged resource | To be compared by key |
| `design_kind` | `person`, `system`, `external_system`, `application`, `service`, `database`, `storage`, `network`, `subnet`, `gateway`, `firewall`, `load_balancer`, `dns`, `private_link`, `integration`, `api`, `queue`, `topic`, `event_stream`, `container_platform` or `compute` | No |
| `technology` | Free text, such as `PostgreSQL 16` | No |
| `provider` and `resource_id` | `aws`, `azure`, `gcp`, `oci` or `vmware`, and the ID the provider gives the one resource the shape stands for (an ARN, an Azure resource ID, a Google Cloud full resource name, an OCID, a vCenter ID) | No; only together |

- **Networking and cloud integrations** are deployment and infrastructure
  nodes: a virtual network is a `DeploymentNode` of kind `network`, a private
  endpoint an `InfrastructureNode` of kind `private_link`, a queue between two
  systems one of kind `queue`. Bind a node to its resource when it stands for
  exactly one; give it the application's dog-tag when it is part of an
  application's design.
- **Relationships** are lines. Draw each from the element that uses to the
  element that is used, and write what it does on the line. The arrowhead is
  not read; the end you started the line at is its source.
- **Containment** is grouping: put a container's components inside its shape
  or group, as on any Lucidchart page the connector reads.
- **What does not follow the conventions** is left out and said in
  `Design_Convention_Issues` on the shape: a level that is not one of the six,
  an unknown kind or provider, a provider without a resource ID, a resource ID
  of 1,000 characters or more, a `technology` longer than 250 characters.
  Fix the custom data and the next sync clears it.
- **Text is kept plain.** Formatting on a line's text or in `technology` is
  dropped. A `technology` that begins with `=`, `+`, `-` or `@` is given a
  leading apostrophe so no spreadsheet runs it; a line's text is kept as
  written inside `Design_Relationships`, which reads `to <target>: <text>`.
  A line's text longer than 250 characters is cut between two words; when a
  shape's lines do not fit in 1,024 characters, the field keeps as many whole
  as fit and ends with `... and N more`.
- **A key is a claim.** Nothing checks that the application a `dog_tag` names
  is yours, or the resource a binding names. A key that is not yours makes
  the reports say something false about somebody else's application, so use
  your own.

After each sync, open the report "Design and Running Differences" in the
`lucidchart` workspace, or query `vw_design_consistency_current`:

| `Design_Finding_Kind` | Means | Do |
|---|---|---|
| `Designed, not running` | No record of a running source carries the key, or no discovered resource has the ID a shape is bound to | Build it, or correct the key or the binding |
| `Running, not designed` | Running records carry a key no design element names | Draw it, or accept that it is not designed yet |
| `Relationship designed, not running` | The design joins two keys that no running connection joins | Check the integration was built |
| `Relationship running, not designed` | A running source connects two keys the design does not join | Draw the line, or question the connection |

`Design_Comparison_Status` says `Compared in part` when a running source the
run is set to read was not read, was left out of the run, could not list a
kind of resource or had its read held back as one that may be partial, as a
deletion breaker does, in this run or at an earlier push not answered since;
nothing is then called not running. It says the same when
the read of the designs was held back, and nothing is then called not
designed; the record's detail says which. On the "Design
Consistency" record it says `Comparison failed` when the run could not compare
at all, and no difference is then listed. An empty report means agreement only
when that record says `Compared with every running source`;
`vw_design_comparison_current` holds the same record as one row, with the
total of each kind. An element drawn on several pages with one name and one
binding is one difference, not several. The report "Design
Elements and What Runs" lists each element with its status, and the viewpoint
"Design to Running" follows the `Designs` references from an element to the
application, the product or the resource it designs.

A design is changed in Lucidchart, never in Ardoq: the next sync overwrites the
design workspace from the documents. To bring a diagram drawn before these
conventions into Ardoq once, an administrator may use Ardoq's AI Visual
Importer into a Scenario
([Runbook 35](ardoq_sync_runbooks.md#runbook-35-lucidchart-designs-the-design-workspace-and-ardoqs-native-lucidchart-integration));
the sync does not.

### 4.3 Infrastructure and Cloud Architects (IA)

**1. Workspaces and CSDM 5.0 scope.** `azure`, `aws`, `gcp`, `oci`, `vmware` and
`ansible`, reconciled against `architecture` (`04-deployment/` and
`05-infrastructure/` `runtime` bindings, `Realized by runtime resource`) and
`servicenow` (Infrastructure CIs, Technical Services and Technical Service
Offerings, `Discovered as` from Discovery CIs, `Standardized on` from
Technology Products). CSDM domain: Service Delivery.

**2. Daily workflow.**
- The estate is changed in Terraform, Ansible and vCenter, never in Ardoq.
- Every runtime binding names the identifier its connector records: the AWS
  Cloud Control identifier, the Azure ARM ID, the GCP asset name, the OCID, or
  the vCenter ID (`vm-101`, `host-10`, `domain-c8`).
- After each sync, run `ardoq-sync --drift --fail-on-drift` and work the
  findings by kind:

| Drift kind | Meaning | Fix |
|---|---|---|
| `phantom` | A binding whose resource is not in the inventory | Build it, or remove the binding |
| `shadow` | A discovered resource no binding claims | Declare it in `04-deployment/` or `05-infrastructure/`, or decommission it |
| `configuration` | Type or reported property differs from the binding | Align the resource or the binding |
| `resiliency` | Observed multi-zone, encryption at rest or backup retention short of the node's `nfr` or its pattern's profile | Fix the resource; a high finding fails `--fail-on-drift` |
| `not_observable` | No verified provider field shows the capability | Record evidence another way, or accept the gap |

- Review the technology-product diagrams drawn from the staged inventory
  (`python -m ardoq_sync.architecture.diagrams <repository> --products --inventory <dir> --out <dir>`,
  [Runbook 21](ardoq_sync_runbooks.md#runbook-21-draw-the-technology-product-diagrams)).

**3. Dog-tag, policy, lineage and data quality duties.** Enforce the dog-tag in
every provisioning path: Azure and AWS tags, GCP labels (`apm00421__trmp00108`,
since a label value cannot hold a comma or a space), OCI freeform and defined
tags, a vSphere tag in a category named `dog-tag`, and an AWX host variable.
Every discovered resource below its account and region should carry an
`APMnnnnn`: without one it is scored `Dog_Tag` missing (`MISSING_DOG_TAG`), and
its spend stays unallocated (`UNALLOCATED_FINOPS_COST`). Clear
`PHANTOM_CMDB_CI` (a CI naming a resource no connector found),
`UNTRACKED_CLOUD_RESOURCE` (a resource no CI names) and `STALE_DISCOVERY_CI`
(not seen within `CANONICAL_STALE_DISCOVERY_DAYS`, default 14) with the
ServiceNow Discovery team. Remediate `Threatens` matches from the threat engine
(for example S3 misconfiguration or an unpatched VM) on the resource.

**4. Dashboards and queries.** Declared-versus-discovered runtime and
unclaimed infrastructure; resiliency and recovery readiness;
regulatory compliance and signed evidence; enterprise
cyber and architectural risk posture; multi-cloud footprint; and
TBM spend: rightsizing and commitment coverage. In Genie, the `arb`
space and `mv_finops_tbm_posture`:

```text
Which declared elements were not found (phantom drift), and which discovered resources does no element declare (shadow drift), in the newest drift report?
What is our rightsizing savings opportunity by TBM tower?
What is our average commitment coverage by FinOps platform?
```

```sql
SELECT drift_kind, provider, count(1) AS findings
FROM `<catalog>`.`<read_schema>`.v_evidence_drift_findings
WHERE created_at = (SELECT max(created_at) FROM `<catalog>`.`<read_schema>`.v_evidence_drift_findings)
GROUP BY drift_kind, provider
ORDER BY findings DESC
```

Where an application runs and what of it the internet reaches is read from
five Gold views (ADR 0076), by the infrastructure architect and by the
architect who reviews its security:

| Question | View | Read it this way |
|---|---|---|
| Where does it run? | `vw_hosting_current` | One row for each resource: kind, provider, account, region or site, cluster and namespace. `hosting_relation` says how the row is known: `DEPLOYED_IN` is what the architecture file declares, `SUPPORTED_BY` the key read on a running resource, `RUNS_ON` the CMDB. `Not reported` is a value no source gave; the account is one only when the provider's ID is of its form, so an AWS bucket or EC2 instance names none |
| Is the cluster the cloud resource? | `vw_hosting_links_current` | The run's own conclusion, in its words. A cluster without `to_enterprise_entity_id` shows why in `link_status`; `Not read` means the run never compared it, `Not recognised` that its record holds a status that is none of the run's words |
| What is exposed? | `vw_internet_exposure_current` | `exposure_status` first. `Internet exposed` has a reason and one word: `Stated` by the provider, `Inferred` from a rule, a path or a host name. `None found` is assessed and closed. `Not reported` and `Not read` are no finding either way. A load balancer service of a cluster says what its own status states (ADR 0083); where that is a host name, as on AWS, look at the row of the load balancer itself |
| Which identities are privileged? | `vw_identity_privilege_current` | A list of its own. `identity_link` says what ties the identity to the application: its key, a grant its source lists on a resource of the application (a row of `vw_permitted_access_current`), or a resource that runs as it. A registration, a policy and a group membership are no grant and no row. A privilege says what an identity may do, never that the internet reaches anything |
| One line for the board | `vw_application_hosting_exposure_current` | `exposure_status` is `None found` only when every resource was assessed and found closed. `hosting_status` is `None found` only when every running source in use was read in the newest run that read any of them; `Partly read` and `Not read` are no finding, and `hosting_sources_read` names the sources that were read. A later run that read no running source at all leaves the status as it was, so read the age of the data beside it. Read the counts beside the status |

The first, the third and the fourth hold accounts, addresses, host names and
identities and are granted as the exposure views are. The summary and the
links hold none and are in the `arb` Genie space. Most rows say `Not read`
until `feature.network_exposure.enabled` is on, and a cluster's link until
`feature.kubernetes_cloud_links.enabled` is: bring an application to review
with those two read, or state that they were not.

```text
Where does a given application run, and is any of it reachable from the internet?
For which applications was the exposure of a resource never read?
```

```sql
SELECT e.canonical_name, h.hosting_status, h.exposure_status, h.exposed_resources,
       h.none_found_resources, h.not_reported_resources, h.not_read_resources
FROM `<catalog>`.`04_gold_architecture`.vw_application_hosting_exposure_current h
JOIN `<catalog>`.`04_gold_architecture`.vw_canonical_entity_current e
  ON e.enterprise_entity_id = h.application_enterprise_entity_id
WHERE h.exposure_status <> 'None found'
ORDER BY h.exposed_resources DESC
```

What is affected if an application fails, and how far each answer of a
review can be trusted, is read from seven Gold views (ADR 0077). Read the
coverage first: it says which of the other answers the data can give.

| Question | View | Read it this way |
|---|---|---|
| Which areas does the data answer? | `vw_application_review_coverage_current` | One row for each application and area. `Answered` and `Partly answered` hold a finding; `None found` says every source the rules name for the area was read in the newest run and holds nothing; `Not reported` says a source that holds the application is silent; `Not read` says nobody looked, in the newest run or ever, and `sources_not_read` names who. `answered_by`, `not_reported` and `not_read` say why. It is a status, never a score |
| What is affected if it fails? | `vw_impact_current` | Filter on `failed_enterprise_entity_id`. `Affected` is what the relationship types along `impact_path` say; `Possibly affected` is a connection of no known direction and is never a finding. Read `walk_status`: only `Complete` is the whole answer. `Stopped at possibly affected things: N` means nothing was followed from N things, so ask of each by itself; a walk that says `Cut off` did not reach everything. The rows are the walk of the newest run of the canonical model, or say `Walk of an older run` with the run they are of: such a row is no answer of today |
| One line for the board | `vw_application_impact_current` | The counts at one step and beyond, how many are applications, and their criticalities. Nothing past a possibly affected thing is in a count. `None found` is said only where every dependency source the rules name was read in the newest run |
| What must it recover to? | `vw_application_recovery_objectives_current` | `Required` is what the design asks of the application or a part; `Provided` is what a thing the application runs on says it gives, a part of another application among them, and is no target of the application. `Declared and not read` marks a value that is no whole number of minutes, shown as written. The view does not compare them |
| What runs with no application named? | `vw_unattributed_resources_current` | Running resources whose entity carries no application key, or a key no application holds (`Key of no known application`). `Linked without a key` has an application by another route; `Not read` says that the rows are of an older run |
| How old is the data? | `vw_review_sources_current` | Each source the rules name, with whether the newest run read it and the age of its last reading in days of UTC. One that never gave a batch says `Not read` with no reading |
| Which links of the sync are in the data? | `vw_cross_source_links_current` | Twelve kinds of link, `Carried`, `Partly carried` or `Not carried`, with the view that holds each and the gap |
| Which policy violations and drift findings does it have? | `vw_architecture_findings_current` | Filter on `application_key`. `finding_status` is `Open`, `Waived` (with `waived_until`), `Not observable` or `Not compared`; the last two are no finding of a difference. `severity` is the word of the source, or `Not reported`. `finding_tie` says `Untied` with `untied_reason` for a finding no identifier ties to an application: it belongs to none and is never dropped. A `Not compared` finding names an element whose binding the comparison did not look at, one bound since it was made among them. The detail says what differs and not the two values. `evidence_id` and `evidence_sha256` point to the signed envelope (ADR 0079) |
| Was the policy engine or the drift comparison run at all? | `vw_architecture_evaluations_current` | Two rows, always. `Not read` with `evaluation_reason` means nothing can be said of any application for that engine: it is never a clean result. `findings_in_evidence` above `findings_listed` means the list was cut. `evaluation_scope` names the rules that were not applied and says how many bindings of the design were compared; `rules_applied` of zero is a policy that asked nothing |
| Which running resource does a finding name? | `vw_architecture_finding_resources_current` | The resource as the evidence names it and, where a cloud record carries its ID, that entity, with `declared_value` and `observed_value` where a value differs. A resource no design declares has `finding_kind` `shadow` |
| Which decisions govern it? | `vw_application_decisions_current` | Filter on `application_key`. `decision_tie` says whether a decision governs the application, a part of it, or a capability, product or other thing it is related to (`governed_name` names the first two kinds). `decision_state` is that of the approved version, or of the newest where none is approved; `newer_version` says that a change is under way. `Not reported` is never approved. A decision is opened in ServiceNow by `decision_address`, or read in the design's repository by `decision_file`. No row is no finding of none: read the area `decisions` first |
| How did it score, and on how much? | `vw_application_scorecards_current` | One row an application, with the scores the scorecard in Ardoq shows. An empty score is not assessed and never zero; `waf_pillars_not_assessed` names those pillars, and `assessed_percent` says how much of the rules could be judged. No row: read the area `scorecard` of the coverage. It is evidence, never an approval |
| Which scorecard rules does it fail? | `vw_application_scorecard_findings_current` | One row a rule: `failing_resources` of `assessed_resources`, up to ten names in `failing_sample` and what to change in `remediation` |
| What are its products set up to do? | `vw_application_product_capabilities_current` | One row for each cloud, kind of resource and capability: `In use`, `Partly in use` or `Not in use`, with up to twenty resources that do not use it in `resources_without`. `Not looked for` counts resources nobody read the settings of: never read it as `Not in use`. A policy above a resource may enforce what its own settings do not show |

The policy and drift findings have no flag and no setting (ADR 0079): a run
with the canonical data model on stages what its policy evaluation signed and
the newest drift comparison in its store, where that is no older than seven
days before the run. When `vw_architecture_evaluations_current` says
`Not read`, read `evaluation_reason`: no policy was evaluated in the run, no
comparison has been written, the newest is too old, is dated in the future or
does not state which bindings it compared, the evidence could not be verified,
or the run did not read the designs. A comparison made before the platform
stated the bindings is made again with the drift command. The run's audit
event `canonical.findings.failure` marks an engine whose staging failed, and
`canonical.findings.unverified` evidence that did not verify; the run itself
goes on. A finding that is `Untied` is fixed at its source: give the element a
record the design declares, bind it to the resource by the provider's ID, or
tie the element to its application. One whose binding changed since the
comparison, and an element that is `Not compared`, are settled by the next
comparison.

The decisions come from two places and are never joined, since only a title could
join them (ADR 0084). Those of ServiceNow are written and approved there; the
files of a design are what its repository holds. A decision the view ties to no
application says why in `untied_reason`: relate it in ServiceNow to the
application, or name the element it is about in the front matter of its file.

The direction a failure travels along each relationship type is one entry
of `src/ardoq_sync/impact_coverage/rules.json`: change it there. A type an
architecture file writes in its own words has no entry and is
`Possibly affected`. Where a source states a type and its direction cannot
be trusted, name the two in `doubtedDirections` of the same file: what that
source alone states is then `Possibly affected` both ways. None is named as
shipped. `Rack::Racked in` was on no ServiceNow instance read: where yours has
it and its parent is not the rack, name `CONTAINS` of ServiceNow there.
A source the deployment does not use
reads `Not read` in every area that names it: take it out of `reviewAreas`
and `dependencySources` there. Every consumer reads all seven views; the impact rows,
the recovery objectives and the coverage are in the `arb` Genie space.
`ardoq_publishing` is the deployment's publishing target (`PUBLISH_TARGET`,
ADR 0072): `Publishes to Ardoq`, `Publishes to no Ardoq environment`, or
`Not reported` where the job that builds the views is given none.

```text
What is affected if a given application fails, and how sure is each answer?
Which areas of a review does the data answer for a given application?
```

```sql
SELECT e.canonical_name, i.impact_certainty, i.steps, i.path_relationships,
       i.application_criticality, i.owner_email, i.walk_status
FROM `<catalog>`.`04_gold_architecture`.vw_impact_current i
JOIN `<catalog>`.`04_gold_architecture`.vw_canonical_entity_current e
  ON e.enterprise_entity_id = i.affected_enterprise_entity_id
WHERE i.failed_enterprise_entity_id = '<the application>'
ORDER BY i.impact_certainty, i.steps
```

All of the above for one application is one answer, the review pack
(ADR 0078): `GET /api/v1/applications/{application_key}/review-pack`, or
the MCP tool `get_application_review_pack`, with the number of the
application's ServiceNow business application as the key. Read it in this
order:

1. `summary`: the thirteen areas of `review_coverage` say which of the parts
   below the data answers. An area that is `Not read` or `Not reported` is
   a gap in the data and never a finding of none. The areas `policy findings`
   and `drift findings` (ADR 0079) say `Not read` when the policy engine or
   the drift comparison was not evaluated in the newest run, and
   `None found` only when it was, over a design that declares the application.
   A policy with no rule applied is `Not reported`. So is drift where the
   design binds nothing of its own, where a node is bound to no resource and
   where a container or component is deployed nowhere; what another design
   binds does not count. A binding the comparison did not look at is
   `Not read`. A change to a bound element since the comparison is not seen
   until the next one. The area `decisions` (ADR 0084) is `Not read` until
   ServiceNow's decisions are, and `Partly answered` where only the design holds
   one. The area `scorecard` (ADR 0090) is `Not read` where the newest run did not
   score, and `product capabilities` is `Not reported` where no library says what
   to look for.
2. `composition`, `infrastructure`, `data_flows`, `impact` and `findings`:
   each section is the rows of one view, with the view's own columns. The
   section names the columns that say a row's basis, its source and the
   batch it was read in. A section with no row says in `empty_means` what
   that does and does not show, and names, in `absence_read_from`, the
   column that says whether nothing was found, nothing was reported or
   nothing was read. In `findings`, read `entity_findings` beside
   `data_quality_findings`: a finding is written on an entity, so most are
   found by the IDs of the application, of its design elements and of its
   running resources, and `found_on` says which. A finding on a running
   resource is of something that may host other applications too.
   `declared_risks` and `risk_links` are the risks a design declares for
   the application and what each is tied to, whichever reference type the
   engine writes the tie with. `threat_model` and `threat_model_links` are
   the threats and countermeasures of an IriusRisk component that a design
   declares for an element (`threatModelComponents`); they are there only
   where the match rule `CROSS_WORKSPACE_LINK` is on, and with it off the
   section is empty and says that this is no finding of no threat.
3. `questions`: the questions for the application team, one for each gap,
   by the rules `src/ardoq_sync/review_pack/rules.json` names. A question
   over many rows is asked once and says how many. Change what
   is asked there.
4. `cut`, `withheld` and `not_in_pack`: what the answer left out. A section
   holds 50 rows unless `section_limit` asks for up to 200; the thirteen
   sections that say what may be vulnerable where need `intel.read`; and a
   scorecard whose key no application holds is only in the views.

The pack approves nothing and scores nothing: the decision is the board's.

**5. ARB duties and executive deliverables.** Certifies the deployment layer of
every Track 2 design, owns the drift and resiliency findings of Tier 1 systems,
and reports rightsizing savings, commitment coverage and environment parity to
the CTO and CFO.

### 4.4 Data Architects (DA)

**1. Workspaces and CSDM 5.0 scope.** `collibra` (`CollibraCommunity`,
`CollibraDomain`, `CollibraSystem`, `CollibraDataset`, `Flows To` lineage and
`Data_Sensitivity`), `servicenow` (Information Objects), `architecture` (data
stores, event topics, sensitive interfaces) and the Unity Catalog canonical
model (Bronze, Silver, Gold in `01_bronze_raw`, `02_silver_cleansed`,
`02b_silver_identity`, `03_silver_canonical` and `04_gold_architecture`). CSDM
domain: Design and Planning (Information Object).

**2. Daily workflow.**
- Classifications are set in Collibra, which wins `data_sensitivity` in the
  canonical model for a value stated on the asset; a value a system takes
  from its tables only raises what another source states, never lowers it
  (ADR 0073). Collibra attribute types holding sensitivity are configured as
  `COLLIBRA_SENSITIVITY_ATTRIBUTE_TYPE_IDS`, and those holding the dog-tag as
  `COLLIBRA_DOG_TAG_ATTRIBUTE_TYPE_IDS`.
- The relation types that place a table in its system and that record a flow
  are named in `COLLIBRA_RELATION_TYPES`; left out, they are Collibra's
  out-of-the-box types (ADR 0073). A system or table without either says why
  in `collibra_containment` and `collibra_flows`.
- Lineage is verified end to end: a Collibra data set flows to the cloud storage
  or database in `azure`, `aws`, `gcp` or `oci` that holds it.
- Steward identity: review `quarantine_items`, split wrong merges with
  `entity_match_exclusions`, and read `entity_merge_history` before reversing a
  merge ([Runbook 19](ardoq_sync_runbooks.md#runbook-19-the-canonical-data-model)).

**3. Dog-tag, policy, lineage and data quality duties.** Govern the six DAMA
dimensions, each scored per source in `vw_data_quality_dimension_scores` and
`mv_data_quality_six_dimensions`, and every finding in
`vw_data_quality_exceptions`:

| Dimension | Anomaly codes (severity) |
|---|---|
| Completeness | `MISSING_DOG_TAG` (MEDIUM), `CRITICAL_COMPLETENESS_GAP` (HIGH), `UNALLOCATED_FINOPS_COST` (MEDIUM), `HARDWARE_ASSET_WITHOUT_CI` (MEDIUM), `UNRESOLVED_NAME` (LOW) |
| Validity | `QUARANTINED_RECORD` (MEDIUM), `QUARANTINED_ENTITY` (HIGH), `MALFORMED_DOG_TAG` (MEDIUM), `INVALID_CSDM_LIFECYCLE` (MEDIUM), `UNAPPROVED_AI_IN_PROD` (HIGH), `UNLICENSED_SOFTWARE_EXPOSURE` (HIGH), `EXPIRED_VULNERABILITY_DEFERRAL` (HIGH), `UNCONFIRMED_SHORT_SOAK_ROTATION` (MEDIUM) |
| Uniqueness | `QUARANTINED_RECORD` duplicates (MEDIUM), `DUPLICATE_BUSINESS_KEY` (HIGH), `AMBIGUOUS_NAME` (MEDIUM) |
| Consistency | `ORPHAN_APM_DOG_TAG` (HIGH), `ORPHAN_TRMP_DOG_TAG` (HIGH), `DOG_TAG_CMDB_REL_CONFLICT` (HIGH), `CROSS_SOURCE_ATTRIBUTE_CONFLICT` (MEDIUM), `RESTRICTED_DATA_TO_EXTERNAL_AI` (HIGH), `VENDOR_NAME_MISMATCH` (MEDIUM) |
| Accuracy | `PHANTOM_CMDB_CI` (HIGH), `UNTRACKED_CLOUD_RESOURCE` (LOW), `SHADOW_AI_RESOURCE` (HIGH), `ZOMBIE_DISPOSED_HARDWARE` (HIGH) |
| Timeliness | `STALE_DISCOVERY_CI` (LOW), `EOL_ASSET_IN_PROD` (HIGH), `OVERDUE_CRITICAL_VULNERABILITY` (HIGH), `OVERDUE_APP_SITE_ROTATION` (HIGH), `OVERDUE_ESXI_HOST_ROTATION` (MEDIUM), `OVERDUE_NAME_CORRECTION` (LOW) |

Each row names the source, record, enterprise entity, dog-tag and field, with a
`remediation_action` for the owner, and holds no payload. The same findings are
served by `GET /api/v1/data-quality-exceptions` (scope `sync.read`), filterable
by `severity`, `anomaly_code`, `dama_dimension`, `source_system`, `run_id`,
`enterprise_entity_id` and `dog_tag`. The two Vulnerability Response codes,
`OVERDUE_CRITICAL_VULNERABILITY` and `EXPIRED_VULNERABILITY_DEFERRAL`, reach only a
caller that also holds `intel.read`; without it they are left out, and a filter
that names one is refused with 403 (ADR 0032):

```text
GET /api/v1/data-quality-exceptions?severity[eq]=HIGH&dama_dimension[in]=consistency,accuracy&sort=anomaly_code&limit=100
```

In Ardoq, each scored component carries `data_quality_score` (0 to 100),
`data_quality_status` (`Complete`, `Incomplete` below 100, `Critical Gap` below
50) and `missing_required_fields` once they are mapped in `ATTRIBUTE_REGISTRY`;
a Broadcast to `Survey_Owner_Email` asks each owner for what is missing until the
score reaches 100 ([Runbook 22](ardoq_sync_runbooks.md#runbook-22-genie-spaces-and-data-quality-remediation)).

**4. Dashboards and queries.** Canonical identity stewardship and
quarantine review; application criticality and risk heatmap;
data governance, sensitivity and Collibra lineage; and data quality scorecard and missing-attribute broadcasts. In Genie, the `arb`
and `business_owner` spaces:

```text
Which sources have the lowest data quality, and on which dimension?
Which high-severity data quality exceptions are open, by anomaly code?
Which of my applications are missing an owner or a classification?
```

```sql
SELECT source_system,
       MEASURE(overall_data_quality) AS overall_data_quality,
       MEASURE(completeness_score) AS completeness_score,
       MEASURE(consistency_score) AS consistency_score
FROM `<catalog>`.`04_gold_architecture`.mv_data_quality_six_dimensions
GROUP BY source_system
ORDER BY overall_data_quality
```

**5. ARB duties and executive deliverables.** Confirms classification and
lineage for every `RESTRICTED` or `SECRET` data flow in Track 2, signs off zero
HIGH exceptions on the entities a design touches, and reports data quality,
unclassified exposure and corroboration to the CDO and CIO.

---

## 5. C-Suite Architectural Insights Playbook

Architects deliver executive insight from two places that agree because they
are fed by the same sync: Ardoq executive dashboards for navigation,
and certified Unity Catalog metric views queried through Databricks Genie for
the numbers.

### 5.1 The ten governed metric views

| Metric view | Over | Governed measures |
|---|---|---|
| `mv_enterprise_risk_posture` | Active current entities | `active_entities`, `average_inherent_risk`, `highest_inherent_risk` (0 to 100), `exploited_entities`, `tier_one_entities` (`TIER_1` or `CRITICAL`), `restricted_data_entities` (`RESTRICTED` or `SECRET`), `exploited_share`; dimensions include `dog_tag_apm`, `dog_tag_trmp`, `csdm_class`, `csdm_domain`, `csdm_lifecycle_stage`, `owner_email` |
| `mv_pattern_and_resiliency_conformance` | Active pattern-bound elements | `bound_elements`, `compliant_elements`, `non_compliant_elements`, `exempt_elements`, `conformance_rate`; dimensions include `pattern_id`, `pattern_role`, `pattern_conformance`, `dog_tag_apm`, `dog_tag_trmp`, `csdm_class`, `owner_email` |
| `mv_estate_and_provenance_health` | Current entities, active or stale, without cloud security findings (ADR 0048) | `entities`, `stale_entities`, `multi_source_entities`, `entities_without_owner`, `unclassified_entities`, `multi_source_share`, `stale_share`; dimensions include `owner_provenance`, `sensitivity_provenance`, `dog_tag_apm`, `dog_tag_trmp`, `csdm_class`, `csdm_domain`, `csdm_lifecycle_stage`, `owner_email` |
| `mv_data_quality_six_dimensions` | Dimension scores per source | `sources`, `overall_data_quality`, `completeness_score`, `validity_score`, `uniqueness_score`, `consistency_score`, `accuracy_score`, `timeliness_score`, `quarantined_records` |
| `mv_finops_tbm_posture` | `vw_fact_entity_finops_current` | `cost_records`, `actual_spend`, `budget`, `forecast`, `budget_variance`, `unallocated_spend`, `unallocated_share`, `rightsizing_savings`, `average_commitment_coverage`; dimensions include `currency_code`, `fiscal_period`, `tbm_tower`, `tbm_sub_tower`, `tbm_cost_pool`, `cost_center`, `business_unit`, `source_platform`, `allocation_method`, `dog_tag_apm`, `dog_tag_trmp` |
| `mv_ai_governance_posture` | `vw_ai_governance_current`: each active AI entity once per fiscal period and currency of its cost | `active_ai_entities`, `shadow_ai_entities` (discovered cloud AI resources with no ServiceNow record, as `SHADOW_AI_RESOURCE` reports them), `unapproved_ai_entities` (running AI systems that are rejected, unapproved or of the unacceptable tier, as `UNAPPROVED_AI_IN_PROD` reports them), `high_risk_ai_entities`, `ai_actual_spend` (per `currency_code`); dimensions include `ai_risk_tier`, `ai_approval_status`, `ai_model_family`, `ai_hosting_type`, `csdm_class`, `owner_email`, `dog_tag_apm`, `dog_tag_trmp`, `fiscal_period`, `currency_code` |
| `mv_it_asset_lifecycle_posture` | `vw_it_asset_lifecycle_current`: each active entity that carries an asset attribute (ADR 0032) | `tracked_assets`, `assets_past_end_of_life`, `assets_past_end_of_support`, `assets_with_expired_warranty`, `disposed_assets_still_discovered` (as `ZOMBIE_DISPOSED_HARDWARE` reports them), `non_compliant_software_products`; dimensions include `asset_lifecycle_state`, `license_compliance_status`, `csdm_class`, `owner_email`, `dog_tag_apm`, `dog_tag_trmp` |
| `mv_vr_exposure_posture` | `vw_vr_exposure_current`: each active entity with a Vulnerability Response remediation status (ADR 0032) | `entities_with_open_vulnerable_items`, `open_vulnerable_items`, `critical_vulnerable_items`, `entities_past_remediation_target`, `entities_with_expired_deferral`, `unpatchable_exposures` (a critical item open past end of life or support); dimensions include `vr_remediation_status`, `csdm_class`, `owner_email`, `dog_tag_apm`, `exploitation_state` |
| `mv_app_site_rotation_posture` | `vw_app_site_rotation_compliance`: each Business Application the rotation ledger places, once (ADR 0033) | `applications`, `overdue_applications`, `compliant_applications`, `never_rotated_applications`, `average_days_since_last_rotation`; dimensions `rotation_compliance_status`, `application_criticality`, `active_site_kind`. Empty until rotation attestation is on |
| `mv_platform_sync_slo` | Sync run results | `runs`, `source_runs`, `items_extracted`, `upserts`, `deletes`, `stale_items`, `breaker_trips`, `breaker_trip_rate`, `latest_run_date` |

Print any of them with
`python -m ardoq_sync.canonical.genie_ontology --catalog <catalog> --read-schema <schema> --metric-view <name>`.

### 5.2 Genie spaces and their guardrails

| Space | For | Certified views | Metric views |
|---|---|---|---|
| `arb` | Architecture Review Board | `vw_canonical_entity_current`, `vw_fact_entity_relationships_current`, `v_evidence_drift_findings`, `v_evidence_policy_violations`, `vw_data_quality_entity_scorecard`, `vw_data_quality_quarantine_summary`, `vw_data_quality_dimension_scores`, `vw_data_quality_exceptions`, `vw_app_site_rotation_compliance`, `vw_fact_app_site_rotations_current`, `vw_application_data_flows_current`, `vw_application_flow_coverage_current`, `vw_permitted_access_current`, `vw_application_components_current`, `vw_application_technologies_current`, `vw_application_interfaces_current`, `vw_application_repositories_current`, `vw_application_build_coverage_current`, `vw_application_hosting_exposure_current`, `vw_hosting_links_current`, `vw_impact_current`, `vw_application_recovery_objectives_current`, `vw_application_review_coverage_current` | `mv_pattern_and_resiliency_conformance`, `mv_estate_and_provenance_health`, `mv_data_quality_six_dimensions`, `mv_finops_tbm_posture`, `mv_ai_governance_posture`, `mv_it_asset_lifecycle_posture`, `mv_app_site_rotation_posture` |
| `product_owner` | Product owners | `vw_canonical_entity_current`, `vw_fact_entity_exposures_current`, `vw_fact_entity_relationships_current`, `v_evidence_threat_exposures`, `v_evidence_drift_findings`, `v_evidence_policy_violations`, `vw_data_quality_exceptions`, `vw_fact_entity_finops_current`, `vw_app_site_rotation_compliance`, `vw_fact_app_site_rotations_current` | `mv_enterprise_risk_posture`, `mv_pattern_and_resiliency_conformance`, `mv_finops_tbm_posture`, `mv_ai_governance_posture`, `mv_it_asset_lifecycle_posture`, `mv_vr_exposure_posture`, `mv_app_site_rotation_posture` |
| `business_owner` | Business owners | `vw_canonical_entity_current`, `v_evidence_policy_violations`, `vw_data_quality_entity_scorecard`, `vw_fact_entity_finops_current`, `vw_app_site_rotation_compliance` | `mv_enterprise_risk_posture`, `mv_estate_and_provenance_health`, `mv_data_quality_six_dimensions`, `mv_finops_tbm_posture`, `mv_ai_governance_posture`, `mv_it_asset_lifecycle_posture`, `mv_app_site_rotation_posture` |
| `c_suite` | CIO, CTO, CISO, CDO, CFO | `vw_canonical_entity_current`, `v_environments`, `v_sync_run_results`, `v_evidence_drift_findings`, `v_evidence_policy_violations`, `vw_fact_entity_finops_current` | All ten: `mv_enterprise_risk_posture`, `mv_pattern_and_resiliency_conformance`, `mv_estate_and_provenance_health`, `mv_data_quality_six_dimensions`, `mv_finops_tbm_posture`, `mv_ai_governance_posture`, `mv_it_asset_lifecycle_posture`, `mv_vr_exposure_posture`, `mv_app_site_rotation_posture`, `mv_platform_sync_slo` |

Every space carries the same rules (`_SHARED_RULES` in
`src/ardoq_sync/canonical/genie_ontology.py`), and architects should hold
hand-written answers to them too:

- **Count an entity once.** `vw_canonical_entity_current` holds every enterprise
  ID ever issued, and a merged ID repeats its survivor; count only rows where
  `enterprise_entity_id = current_enterprise_entity_id`, and only active ones
  unless asked about stale or merged ones. The metric views already filter so.
- **Say when a value is a default.** An `UNSPECIFIED` criticality or an
  `UNCLASSIFIED` sensitivity is a default no source gave; `_attr_provenance`
  names `DEFAULT_POLICY` for it. Report it as a gap, not an answer.
- **Never add currencies.** Sum amounts per `currency_code`. Unallocated spend
  (`is_unallocated`) is a finding to report, not a row to drop.
- **Prefer a governed measure** to a hand-written count or rate, and read the
  newest evidence envelope (`created_at`) for the current state of `v_evidence_`
  views.

The `arb` space also reads how an application is built (ADR 0075):
`vw_application_components_current`, `vw_application_technologies_current`,
`vw_application_interfaces_current`, `vw_application_repositories_current`
and `vw_application_build_coverage_current`. Read them with four rules:

- **A version is one source's statement.** `where_found` says which:
  `declared` is what an architecture file says should run, the others what a
  source discovered. Where `version_comparison` is `DIFFERS`, both rows stay
  and neither is the corrected one; the review decides which is stale.
  Only dotted numbers are compared: `16` agrees with `16.4`, and `>=16`,
  `16.x` or `latest` is `NOT COMPARED`, with both texts shown as read. So
  is `16.4` beside `16.4-beta` or `16.4-1ubuntu1`: what follows a hyphen
  must be the same for two versions to agree, and what follows a plus is
  not compared.
- **A tag is not a version.** `image_tag` is what the publisher of an image
  wrote, and the version of an image row is `Not reported`.
- **An empty answer is not a clean one.** Read
  `vw_application_build_coverage_current` first: `Not read` means the source
  gave nothing in the newest run, `Not reported` that it holds the
  application and says nothing of this, `None found` that it was read and
  holds nothing. `DECLARED ONLY` says that no source read in the newest run
  names the technology, not that every source was read; a row, a repository
  link or a catalogue status that rests on an older reading says `NOT READ`
  or `Not read`.
- **A list of libraries is as whole as its repository says.** Read
  `dependency_status` in `vw_application_repositories_current` before the
  libraries: only `Read` says that the report GitHub makes was read whole, and
  even that report leaves out what GitHub's dependency graph does not support.
  `Direct or not placed` is not a word for direct. A library is
  compared with a declared version, and has the status of a catalogue entry,
  only where the rules list it as the technology itself. `Cannot be told` as a
  catalogue status is neither an approval nor a refusal: the catalogue names a
  product, and the library may be a client of it (ADR 0083).

What is installed on which machine is in
`vw_application_installed_software_current`, which only the exposure readers
are granted and no space names.

Create or refresh the spaces from
`python -m ardoq_sync.canonical.genie_ontology --catalog <catalog> --read-schema <schema> --persona <persona>`
([Runbook 22](ardoq_sync_runbooks.md#runbook-22-genie-spaces-and-data-quality-remediation));
Terraform grants each persona group what its space reads
([ADR 0021](adr/0021-genie-persona-grants-and-the-canonical-signing-key.md)).

### 5.3 CIO (EA and DA)

- **Questions:** Is the portfolio rationalising? Is it covered in CSDM? Who owns
  what? Can we trust the data and the platform?
- **Measures:** `active_entities` by `entity_type`; `entities_without_owner` and
  `owner_provenance` (`mv_estate_and_provenance_health`); `overall_data_quality`
  and the six dimension scores (`mv_data_quality_six_dimensions`); `runs`,
  `breaker_trip_rate` and `latest_run_date` (`mv_platform_sync_slo`).
- **Ardoq:** the application criticality and risk heatmap, the multi-cloud footprint dashboard, the Tier 1 resiliency and platform health dashboard, the data quality scorecard and remediation Broadcast.
- **Genie (`c_suite`):**

```text
How complete and consistent is our architecture data?
Did every scheduled sync run this week?
How many active entities have no owner, by entity type?
```

### 5.4 CTO (SA and IA)

- **Questions:** Are we building to our patterns? Is technology sprawl
  shrinking? Does what runs match what we designed, in every cloud?
- **Measures:** `conformance_rate` and `non_compliant_elements` by `pattern_id`
  (`mv_pattern_and_resiliency_conformance`); spend by `dog_tag_trmp` for
  sprawl against the standard products (`mv_finops_tbm_posture`); drift by kind
  from `v_evidence_drift_findings` (through the `c_suite`, `product_owner` and
  `arb` spaces).
- **Ardoq:** the pattern conformance and resiliency scoreboard, the declared-versus-discovered runtime dashboard, the technology radar and lifecycle report, the multi-cloud footprint dashboard, the Tier 1 resiliency and platform health dashboard.
- **Genie (`c_suite`, `arb`):**

```text
What is our reference pattern conformance rate?
Which reference patterns have the lowest conformance rate?
Which declared elements were not found (phantom drift), and which discovered resources does no element declare (shadow drift), in the newest drift report?
```

### 5.5 CISO (SA, IA and DA)

- **Questions:** Where are the crown jewels, how exposed are they, and is
  anything being exploited now?
- **Measures:** `tier_one_entities`, `restricted_data_entities`,
  `average_inherent_risk`, `highest_inherent_risk`, `exploited_entities` and
  `exploited_share` (exploitation `Wide` or `Confirmed`) in
  `mv_enterprise_risk_posture`.
- **Ardoq:** exploit exposure; threat models and
  countermeasures; resiliency and recovery; time-bound
  risk exceptions and their expiry; enterprise risk posture.
- **Genie (`c_suite`):**

```text
What share of our active estate is exploited in the wild?
What share of entities is reported exploited, by criticality?
How many tier 1 entities hold restricted data?
```

### 5.6 CDO (DA)

- **Questions:** How much data is unclassified? Is lineage complete? Do sources
  agree? What is broken, and who fixes it?
- **Measures:** `unclassified_entities` and `sensitivity_provenance`
  (`mv_estate_and_provenance_health`); `multi_source_share` for corroboration;
  `consistency_score` and `accuracy_score`; open findings in
  `vw_data_quality_exceptions`, which the `arb` space and
  `GET /api/v1/data-quality-exceptions` serve.
- **Ardoq:** Collibra lineage; the data quality scorecard and remediation Broadcast, the TBM spend dashboards.
- **Genie (`c_suite` for measures, `arb` for exceptions):**

```text
How many entities are unclassified, and which source would classify them?
What share of our entities is corroborated by more than one source?
Which high-severity data quality exceptions are open, by anomaly code?
```

### 5.7 CFO and VP FinOps (EA and IA)

- **Questions:** What do we spend, against budget and forecast? How much spend
  does nobody own? Where is the waste?
- **Measures (`mv_finops_tbm_posture`, always by `currency_code`):**
  `actual_spend`, `budget`, `forecast` and `budget_variance` by `tbm_tower`,
  `tbm_cost_pool`, `cost_center` or `business_unit`; `unallocated_spend` and
  `unallocated_share`, which the dog-tag eliminates: a cost row is allocated to
  the entity of its CI, else of its cloud resource, else of the Business
  Application or Technology Product its dog-tag names, and is kept unallocated
  otherwise; `rightsizing_savings`; `average_commitment_coverage`.
- **Ardoq:** the TBM spend dashboards, the multi-cloud footprint dashboard.
- **Genie (`c_suite`):**

```text
What is our IT spend by TBM tower, and how much of it is unallocated?
What is actual spend against budget by TBM tower?
Which Business Applications carry the most rightsizing savings?
```

```sql
SELECT currency_code, tbm_tower,
       MEASURE(unallocated_spend) AS unallocated_spend,
       MEASURE(unallocated_share) AS unallocated_share
FROM `<catalog>`.`04_gold_architecture`.mv_finops_tbm_posture
GROUP BY currency_code, tbm_tower
ORDER BY unallocated_spend DESC
```

### 5.8 Product Owners and Business Owners

- **Questions:** Is my application (`dog_tag_apm`) or platform product
  (`dog_tag_trmp`) exposed to exploited CVEs, breaking policies, drifting from
  its reference pattern, carrying open data-quality exceptions, or exceeding
  its TBM budget? Are Survey attestations (`Business_Criticality`,
  `Data_Classification`, `DR_Plan_Verified`) current?
- **Measures and views:** `exploited_entities`, `average_inherent_risk` and
  `tier_one_entities` sliced by `dog_tag_apm`, `dog_tag_trmp` or `owner_email`
  (`mv_enterprise_risk_posture`); `conformance_rate` and
  `non_compliant_elements` by `dog_tag_apm` (`mv_pattern_and_resiliency_conformance`);
  `actual_spend`, `budget_variance` and `rightsizing_savings` by `dog_tag_apm`
  and `currency_code` (`mv_finops_tbm_posture`); blast radius, exposures, drift,
  policy findings and actionable exceptions in `vw_fact_entity_relationships_current`,
  `vw_fact_entity_exposures_current`, `v_evidence_drift_findings`,
  `v_evidence_policy_violations` and `vw_data_quality_exceptions` (`product_owner`),
  plus entity completeness and provenance in `vw_data_quality_entity_scorecard`
  and `mv_estate_and_provenance_health` (`business_owner`).
- **Ardoq:** the policy findings and risk exception tracker, the C4 traceability viewpoint, the exploit exposure dashboard, attestation surveys;
  the data quality scorecard and remediation Broadcast, the TBM spend dashboards.
- **Genie (`product_owner`, `business_owner`):**

```text
Which exploited CVEs, policy violations or drift findings affect APM00421?
Which open data quality exceptions block my application's ARB fast-track?
How does actual spend compare with budget for my applications this quarter?
```

---

## 6. Architecture Review Board Operating Model and Pre-Flight Checklist

The ARB reviews evidence, not slides: an Ardoq Scenario for the picture, the
Git pull request and its gate results for the declaration, and the `arb` Genie
space for the numbers.

### 6.1 Three review tracks

| Track | Qualifies when | Review |
|---|---|---|
| **1. Automated fast-track** | The solution implements an `approved` pattern (`implementsPattern`) and conforms; every technology is `approved` in `10-standards/` with a registered `TRMPnnnnn`; a valid `APMnnnnn`; zero policy violations at error severity; zero `Wide` or `Confirmed` exploited CVEs; an IriusRisk threat model linked (`threatModelComponents`) | Asynchronous: the pull request's gates and one ARB approver |
| **2. Standard ARB review** | A new Context or Business Application; an external or B2B integration (`ace`, `b2bi`); an uncatalogued technology or a `draft` pattern; a cross-cloud or hybrid topology; a `RESTRICTED` or `SECRET` data flow | Live, with the Ardoq Scenario and the Git C4 pull request |
| **3. Exception and waiver review** | Pattern non-conformance; a `deprecated` technology in transition; a resiliency gap; a `high` or `critical` risk | A time-boxed exception: a `policyExceptions` entry in `06-security/` with `rule`, `elementId`, `reason`, `expires` and `approvedBy`, or a risk `exception`. An expired exception fails the gate |

### 6.2 Mandatory pre-ARB automated checklist

- [ ] The seven policy rules pass at error severity
      (`python -m ardoq_sync.architecture.policy_engine --patterns <library> <repository>`).
- [ ] The pull request cites a declared risk ID or a `No risk impact:` reason, and
      no risk or policy exception has expired.
- [ ] Generated diagrams are current
      (`python -m ardoq_sync.architecture.diagrams <repository> --out <dir> --check`).
- [ ] The exposure check against the last evidence snapshot shows no exploited
      CVE (`python -m ardoq_sync.intel.exposure_check <manifest> --snapshot <evidence> --fail-on exploited`).
- [ ] The Business Application `APMnnnnn` and each Technology Product
      `TRMPnnnnn` are registered in ServiceNow, with a valid CSDM life cycle pair
      and a TBM tower.
- [ ] Zero HIGH exceptions on the target entities
      (`GET /api/v1/data-quality-exceptions?severity[eq]=HIGH&dog_tag[eq]=<APMnnnnn>`).
- [ ] Every sensitive data set is classified in Collibra.
- [ ] Each element is linked to its IriusRisk threat model.
- [ ] TBM cost attribution is in place: the resources will carry the dog-tag.

### 6.3 In-meeting live review protocol

1. Open the Ardoq Scenario beside the PROD mainline dependency view and walk the blast radius.
2. Query the `arb` space live: conformance of the pattern
   (`mv_pattern_and_resiliency_conformance`), drift on the systems touched
   (`v_evidence_drift_findings`), open findings (`v_evidence_policy_violations`),
   bad data on the entities (`vw_data_quality_exceptions`) and run cost
   (`mv_finops_tbm_posture`).
3. Record the decision as a MADR record in `09-decisions/` within the same pull
   request, naming the elements it affects.

### 6.4 Post-ARB graduation

1. Merge the Git C4 pull request.
2. Close or archive the Ardoq Scenario; never merge it into the synced
   mainlines.
3. Track the `phantom` drift burndown until every binding has its
   `Realized by runtime resource` link.
4. Let the 6-hour sync enforce the decision from then on: conformance,
   drift and data quality are re-measured on every run.

---

## 7. End-to-End Worked Walkthrough and Cheat Sheet

### 7.1 Modernising Order Management (`APM00421`) onto cloud PostgreSQL on AKS (`TRMP00108`)

Order Management is a Tier 1 Business Application, today on VMware virtual
machines with a self-managed database. The target is the standard cloud
PostgreSQL and AKS platform, Technology Product `TRMP00108`.

**Step 1: EA frames it.** In ServiceNow, `APM00421` exists in
`cmdb_ci_business_app` with its CSDM life cycle pair and TBM tower; `TRMP00108`
exists in `sn_tech_product`, and the PostgreSQL row of `10-standards/` carries
`TRMP00108` in its `trmp` column. The EA opens an Ardoq Scenario on `servicenow`,
`architecture`, `vmware` and `azure`, models the target and asks the `arb`
space: "Which TBM towers carry the most unallocated spend?" to size the cost
case.

**Step 2: ARB, Track 2.** A Tier 1 system moving hosting. The SA presents the
Scenario next to the PROD dependency view; the DA confirms the order data set
is `CONFIDENTIAL` in Collibra; the board approves on condition of
`resilient-web-api` conformance.

**Step 3: SA declares it in Git.** `01-context/order-management.yaml` declares
the software system `order-management` with `fields: {dog_tag: APM00421}`, so
`EXACT_DOG_TAG` will join it to the ServiceNow application, and
`implementsPattern: {id: resilient-web-api, ...}`. Its containers go in
`02-containers/order-management.yaml`:

```yaml
# yaml-language-server: $schema=../.schema/architecture-v2.schema.json
elements:
  - id: order-api
    name: Order API
    type: API
    parentId: order-management
    fields:
      dog_tag: APM00421
      Owner: order-team@example.com
    technologies:
      - name: Python
    nfr:
      tier: 1
      rtoMinutes: 60
      rpoMinutes: 15
    repositories:
      - example-org/order-api
    threatModelComponents:
      - project: order-management
        component: order-api
  - id: order-database
    name: Order Database
    type: Database
    parentId: order-management
    fields:
      dog_tag: APM00421 TRMP00108
    technologies:
      - name: PostgreSQL
```

`04-deployment/` maps both containers onto the AKS and database nodes, and
`05-infrastructure/azure.yaml` declares the database node with its `runtime`
binding to the flexible server's ARM ID and its `nfr` (multi-zone, encryption,
backup retention, RTO and RPO). The pull request cites the programme's risk ID
and passes the seven rules.

**Step 4: IA provisions with the dog-tag.**

```hcl
resource "azurerm_postgresql_flexible_server" "orders" {
  name = "psql-orders-prod"
  # ...
  tags = {
    "dog-tag" = "APM00421 TRMP00108"
    Owner     = "order-team@example.com"
  }
}
```

The AKS node pools carry the same tags, and the Ansible hosts that remain carry
`dog_tag: APM00421` as a host variable.

**Step 5: DA registers the data.** The order data set in Collibra carries its
classification and the `APM00421` attribute; its `Flows To` lineage ends on the
new server.

**Step 6: the sync converges mainline.** Within six hours of each change:

- the `architecture` tree shows the new containers and nodes, with
  `phantom` drift until the server exists, then `Realized by runtime resource`;
- the `azure` tree shows the server, stamped `Dog_Tag_APM = APM00421` and
  `Dog_Tag_TRMP = TRMP00108`, and ServiceNow's Business Application links to it
  `Supported by`, its Technology Product `Standardized on`, and its Discovery CI
  `Discovered as`;
- the canonical model joins the declared system and the ServiceNow application,
  and the PostgreSQL standard and the `TRMP00108` product, through
  `EXACT_DOG_TAG`, relates the containers by `REALIZED_BY` and the server
  by `SUPPORTED_BY` and `STANDARDIZED_ON`, and allocates each Cloudability cost
  row to the entity of its CI, cloud resource or dog-tag (`allocation_method`),
  so the spend leaves `unallocated_spend`;
- the old VMware machines drop out of vCenter: their components are deleted 7
  days after they disappear (if the decommission is more than 20% of the VMware
  components, the breaker holds it back until an operator accepts it), and any
  `PHANTOM_CMDB_CI` exception remains until ServiceNow retires their CIs.

**Step 7: the C-suite sees it.** In the `c_suite` space, Order Management's
spend appears under its TBM tower in its currency, `conformance_rate` for
`resilient-web-api` counts its bound elements, and `exploited_entities` shows
none of its entities. The SA closes the Scenario; nothing was merged by hand.

### 7.2 Do this / never do this

| Topic | Do this | Never do this |
|---|---|---|
| Scenarios | Model options and target states in a Scenario; present it to the ARB | Merge a Scenario into any of the 22 synced mainlines |
| Mainline RBAC | Give write access only to the `ardoq-sync` service account | Give architects write access to synced mainlines "just for a quick fix" |
| Metamodels | Lock each workspace to its registry types and reference directions | Add an ad-hoc component type to make a diagram look right |
| `SURVEY_ANSWER_FIELDS` | Collect `Business_Criticality`, `Data_Classification`, `DR_Plan_Verified` and `Architecture_Notes` through Surveys and Broadcasts | Map a source attribute onto one in `ATTRIBUTE_REGISTRY`, or hand-edit a mapped field: the next sync overwrites or empties it |
| Renames | Rename at the source and expect a new component plus a 7-day orphan, unless the element comes from CALM and keeps its `unique-id` (case 5) | Rename a synced component in Ardoq |
| Hand-made components | Put human-authored strategy objects in the 15th workspace | Create components in a synced workspace, or paste a `Source: ... \| Type: ...` line into one |
| References | Draw human references with types the sync does not manage | Draw a reference with one of the 7 managed numeric types |
| dog-tag | Tag every resource with its `APMnnnnn` and `TRMPnnnnn` at provisioning | Invent keys, or tag a machine with a key not registered in ServiceNow |
| C4 YAML | Declare elements, bindings, links and the dog-tag in Git, and pass the gates | Hand-edit the `architecture` workspace |
| Collibra | Classify data in Collibra, where `data_sensitivity` is decided | Override sensitivity on an Ardoq component |
| ARB | Decide from the gates, the Scenario and the `arb` Genie space; record a MADR decision | Approve from slides, or waive without an `expires` date |

---

## 8. Reference: Commands, Settings and Flags

| Command | What it does |
|---|---|
| `python -m ardoq_sync.main --operation scheduled` | One cycle: back up every workspace, then sync every source |
| `ardoq-sync --drift --fail-on-drift` | Compare declared runtime bindings with the inventory; exit `3` on drift |
| `python -m ardoq_sync.main --operation accept_orphans --workspace-id <id> --sources <Source> --confirm <id>` | Accept a deliberate removal the deletion breaker withheld |
| `python -m ardoq_sync.architecture.policy_engine --patterns <library> <repository>` | Run the seven policy rules |
| `python -m ardoq_sync.architecture.diagrams <repository> --out <dir> --check` | Fail if checked-in C4 diagrams (Mermaid, Structurizr and `workspace.lucid`) differ from the model |
| `python -m ardoq_sync.intel.exposure_check <manifest> --snapshot <evidence> --fail-on exploited` | Block on exploited vulnerabilities |
| `python -m ardoq_sync.canonical.genie_ontology --catalog <c> --read-schema <s> --persona arb` | Print a Genie space's `serialized_space` |
| `python scripts/bootstrap_platform.py --config <file> --export-ardoq-blueprint` | Write the use-case setup blueprint and guide under `.bootstrap/`: workspaces, fields, reference types, reports, broadcasts, dashboards, surveys and viewpoints (ADR 0031) |
| `python scripts/bootstrap_platform.py --config <file> --discover-ardoq [--out <file>]` | Read each environment's workspaces and print a candidate `ardoq.workspaces` block, holding no secret |
| `python scripts/bootstrap_platform.py --config <file> --audit-ardoq-readiness` | Check every environment against the blueprint with read requests only, and print what is present, missing, ambiguous, unreachable or not configured |
| `python scripts/bootstrap_platform.py --config <file> --ensure-masking-key` | Make the masking key of a DEV or QA deployment where it is missing, in Key Vault and in the Databricks secret scope, without printing it; `--rotate-masking-key` replaces it, and `--repair-masking-key` writes the scope again from the Key Vault where the two disagree (ADR 0061, Runbook 34) |
| `python -m ardoq_sync.main --operation ardoq_readiness` | The same check run by the job, signed as `ardoq_readiness` evidence and read by `GET /api/v1/ardoq-readiness` and the MCP tool `get_ardoq_use_case_readiness` |
| `ardoq-sync-mcp` | Let an assistant read the canonical entities, findings and data quality exceptions through the Model Context Protocol; it cannot change Ardoq, a source or a record (ADR 0028, Runbook 26) |

The API and `ardoq-sync-mcp` read the SQL warehouse unless
`ARDOQ_API_SERVING_STORE=lakebase`, which reads a copy of the same views in
Lakebase Postgres and the warehouse whenever the copy cannot be vouched for.
`GET /api/v1/serving-status` says which store answers and how old the copy is
([ADR 0057](adr/0057-serve-the-api-from-a-lakebase-copy.md), Runbook 32).

| Flag | Default | Controls |
|---|---|---|
| `feature.model_aligner.enabled` | On | Everything a tree's push removes, links included; off, names are still protected and components renamed |
| `feature.aligner_orphan_deletion.enabled` | On | Deleting a source's own orphans after 7 days |
| `feature.clear_unsourced_fields.enabled` | On | Emptying the sync's own fields a source no longer supplies |
| `feature.architecture_repository_links.enabled` | Off | `Implemented by repository` |
| `feature.architecture_threat_model_links.enabled` | Off | `Threat-modelled by` |
| `feature.architecture_runtime_links.enabled` | Off | `Realized by runtime resource` |
| `feature.threat_engine_links.enabled` | Off | `Threatens` |
| `feature.servicenow_runtime_links.enabled` | Off | `Discovered as` |
| `feature.dog_tag_links.enabled` | Off | `Supported by` and `Standardized on` |
| `feature.terraform_state_links.enabled` | Off | `Manages`, reading the IDs of managed resources from HCP Terraform state, and the fields that say on each managed resource whether the inventory holds it and on each AWS, Azure, Google Cloud and OCI resource whether code manages it (ADR 0042) |
| `feature.kubernetes_cloud_links.enabled` | Off | Each Kubernetes cluster's version, flavour, node pools and the cloud instances its nodes are, read from the node listing already made; whether the cloud inventory of the run holds them and their managed cluster; and, with `KUBERNETES_CLOUD_REFERENCE_TYPE`, the links to them. Switches on the `kubernetes` product: its twelve fields on `Kubernetes Cluster`, the report `Kubernetes Cluster Footing`, the viewpoint `Kubernetes Workload to Cloud` and UC-23 are wanted only with it. The AWS reader then needs `eks:ListClusters` and `eks:DescribeCluster` (ADR 0052). |
| `feature.kubernetes_openshift.enabled` | Off | What an OpenShift cluster says of itself, on OpenShift Container Platform, Azure Red Hat OpenShift and Red Hat OpenShift Service on AWS: its version, channel and available updates, its infrastructure, cluster operator health, machine sets and machine config pools, image registry settings, projects, routes and installed operators, and what Azure holds of an Azure Red Hat OpenShift cluster, with or without hosted control planes. **First run:** an OpenShift cluster's `openshift` and `openshift-*` namespaces, and the workloads, services and ingresses Ardoq holds of them, are removed from the Kubernetes workspace, because they are the platform's own and not the estate's applications. A cluster that does not answer the listing of its API groups fails the source and is not taken for a plain cluster. Switches on the `openshift` product: its 56 fields, the `Installed Operator` component type, four reports, three viewpoints and two broadcasts are wanted only with it. The reader needs the `ClusterRole` of `examples/sample-estate/kubernetes/reader-openshift.yaml` (ADR 0063). |
| `feature.openshift_cluster_manager.enabled` | Off | With the flag above also on: the organisation's Red Hat OpenShift Service on AWS clusters, from Red Hat's cluster manager. Each says its version and the versions it can move to, its state, region and AWS account, whether its control plane is hosted, whether its API server and ingresses are reached from outside, its pools and how many reasons limit its support. A cluster the Kubernetes source already reads takes the record and says the service with certainty; one it does not read appears as a cluster of its own, named as Red Hat names it followed by ` (ROSA)`, with these fields and none of the in-cluster ones. Switches on the `openshift_cluster_manager` product: its 18 fields and the report `Red Hat OpenShift Service on AWS Clusters` are wanted only with it. **Runbook:** in the Red Hat Hybrid Cloud Console, as an organisation administrator of the organisation that owns the clusters, create a service account, and give it, through a User Access group, the role that views clusters and nothing more (look for the OpenShift Cluster Manager role named for viewing clusters; the role's exact name could not be confirmed from Red Hat's documentation, and `docs/testing.md` gives the check that settles it). Put its client ID and client secret in Key Vault and name them as `sources.kubernetes.clusterManagerClientId` and `clusterManagerClientSecret`. No role that edits, provisions or administers is needed, and none should be given. If `OpenShift_Cluster_Manager_Record` says `Not reported` on every cluster, the secrets are missing, Red Hat refused the account or Red Hat could not be read: the run's log says which in one warning, the clusters read are pushed all the same, the `ROSA_*` fields keep what they held and nothing is removed, not even a cluster taken off `KUBERNETES_CLUSTERS` meanwhile, which waits for a run that reads Red Hat. The report `Red Hat OpenShift Service on AWS Clusters` lists a cluster while `ROSA_Cluster_Manager_ID` is not empty, so a cluster so marked stays on it with the ID Ardoq holds; the run's summary says the clusters could not be confirmed because Red Hat's cluster manager was not read, and a cluster component kept so says the same on its last line. If two clusters say `Claimed by more than one cluster`, both report the cluster ID of one record: one of them is a copy or a restore of the other, and neither is given the record until they differ. If a cluster says `Listed at another address`, Red Hat lists its cluster ID at another API server address than the entry's `server`: either the cluster is a copy that states another's ID, or it is reached through a proxy, a second name or a port Red Hat's record does not state, in which case write the entry's `server` as Red Hat's record states it. If the log says new roots "are not pushed this run", a cluster was first read while Red Hat could not be read and Ardoq may already hold it, as a listed cluster or under the name its entry had before it was renamed: it is pushed by the first run that reads Red Hat, and stays unpushed while the account is refused. With `feature.kubernetes_openshift.enabled` on, two entries of `KUBERNETES_CLUSTERS` with one server address are refused when the setting is read, so give each cluster one entry before switching it on; with it off such a list is read as before (ADR 0063). |
| `feature.identity_hide_names.enabled` | Off | Every identity source (ADR 0047, ADR 0054, ADR 0056) names a person's component by its kind and the start of a digest of its identifier, such as `IAM user 4f2a9c1b07de` or `OCI user 4f2a9c1b07d3`, and Microsoft Entra ID's owners are counted and not named. Off, a user carries the name its cloud shows, without the domain of a mail address. The identifier stays in a field either way (`AWS_IAM_Unique_ID`, `oci_id`), so the reports still lead an administrator to the user in the cloud's console. Switching it deletes nothing: each person's component is found by the key in its description and renamed in place |
| `feature.gke_cluster_contents_excluded.enabled` | Off | The Google Cloud source leaves out the objects inside GKE clusters (asset types of a `k8s.io` API group), for an estate whose Kubernetes source reads those clusters. Turning it on removes those components from the Google Cloud workspace once, which the disappearance breaker may hold for an operator to accept (ADR 0052). |
| `feature.terraform_governance.enabled` | Off | Each HCP Terraform workspace's drift, last run, module and provider versions and the workspaces it depends on, read from HCP Terraform's explorer, registry, run trigger and state consumer listings; dependencies and module use as `connects` references in the `terraform_cloud` workspace (ADR 0043) |
| `feature.data_architecture.enabled` | Off | Each data store's kind, classification (the most sensitive stated), owner status, region, jurisdiction and what most needs attention, from its tags, labels and place in the tree; what its account, region or catalog adds up to; and which Databricks schema feeds which, from Unity Catalog's table lineage, as `connects` references in the `databricks` workspace. With it on the readiness check also asks for the fields and the six data reports (ADR 0051) |
| `feature.messaging_internals.enabled` | Off | The Azure, AWS, GCP and OCI sources also say what is inside their messaging and streaming services: Event Hubs and Service Bus namespaces with their event hubs, consumer groups, schema groups, queues, topics and subscriptions, read from Resource Manager with GET requests; Kinesis streams and registered consumers, Firehose delivery streams, MSK clusters and topics, SNS topics and subscriptions, SQS queues and Lambda event source mappings, through Cloud Control; Pub/Sub topics, subscriptions and schemas and Managed Kafka clusters, from the Cloud Asset Inventory page already read; and Oracle Cloud's streams and stream pools, from the Streaming administration API, with its queues and notification topics by kind alone. Each is linked to what feeds it and what it sends to with `connects` references, and says what needs attention. Metadata only; a type or listing the reader may not read says `Not reported` and fails nothing, and an AWS type refused in one region is unread in that region alone. With it on the readiness check also asks for the four component types, the twenty-seven fields and the four reports (ADR 0062). **Switching it on changes the component type of every messaging resource Ardoq already holds**: on the first run whose workspace model holds the new types, a namespace, a cluster, a stream, a topic, a queue, a subscription and a schema the cloud sources already synced become `Message Broker`, `Message Channel`, `Message Consumer` or `Message Schema`; until the model holds them each keeps the type it had and the run warns once for each type it lacks. Change with it any report, viewpoint, broadcast or dashboard that selects those components by the type they had; with the flag off again they are mapped to the type they had before |
| `feature.cmdb_first.enabled` | Off | Treating the ServiceNow CMDB as the system of record and the discovery sources as enrichment (ADR 0045): `CMDB_Status` on every configuration item that can be matched and on every discovered resource, what each side holds that the other does not, and the values on which the two disagree. No field either side was read with is changed, and nothing is written to ServiceNow. Off, the nine fields, the two reports, the viewpoint, the broadcasts and the charts are not asked for |
| `feature.cloud_security_findings.enabled` | Off | Each cloud resource's open security findings by severity, highest severity and oldest open age, read from Microsoft Defender for Cloud, AWS Security Hub, Google Cloud Security Command Center and Oracle Cloud Guard; each open critical or high finding as a `Security Finding` component under its resource; `Service not enabled` where the service is off, closed to the connector's identity or has evaluated nothing yet, and `Not reported` where it did not answer the run; a finding that closes is deleted by the next run that reads the service whole (ADR 0048) |
| `feature.network_exposure.enabled` | Off | Whether the internet reaches each Azure, AWS, GCP and OCI resource, through what and on which ports, with `connects` references from an `Internet` component along the way in; the use case `UC-21` with the reports "Internet Exposure" for each cloud, the viewpoint "Internet Exposure Paths" and the CISO and CTO dashboard charts read it, and are part of the blueprint only while the flag is on (ADR 0049) |
| `feature.cloud_network_model.enabled` | Off | The network model of Azure, AWS, GCP and OCI in one vocabulary: networks, subnets, route tables, peerings, transit hubs, gateways, rule sets, private endpoints and DNS zones, with each workload placed in its subnet and network; the use case `UC-25` with the reports "Network Topology", "Networks and Subnets Without Workloads" and "Peerings Across Environments" for each cloud, a network viewpoint for each cloud, the cross-cloud viewpoint "Cloud Network Topology" and the CTO dashboard charts read it, and are part of the blueprint only while the flag is on. The first run with it on retypes the network components already in the Azure, Google Cloud and OCI workspaces, once, and adds the AWS network and Azure's subnets as new components (ADR 0060) |
| `feature.vmware_platform_properties.enabled` | Off | On each VMware virtual machine its secure boot, virtual TPM, encryption and firmware; on each host its maintenance mode, version, build and whether it is behind the newest version in the estate; vSAN on hosts, clusters and datastores; read from vCenter 8.0 Update 1 or later, and `Not reported` where vCenter did not answer. The report and viewpoint "VMware Platform Security" read them (ADR 0053) |
| `feature.entrio_name_normalisation.enabled` | Off | On each ServiceNow business application and technology product the names Entrio or the override file gives, `Name_Match_Status`, `Name_Match_Reason`, `Name_Match_Source`, `Entrio_ID`, `Name_Correction` and `Name_Correction_Reason`, when the answer was confirmed and what it was before; on each application `Application_Sourcing` (`In-House` for an `application_type` of Homegrown); on each technology product Entrio's lifecycle dates for its version; a `Discovered Software` for each title Software Asset Management discovered; four findings on names among the data quality exceptions; the reports of UC-24 (ADR 0059) |
| `feature.entrio_vendor_profile.enabled` | Off | A `CMDB Vendor` for each vendor name, with what Entrio publishes of it and how many applications and products it supplies, and `Vendor_HQ_Location`, `Vendor_Categories`, the hosting, cloud providers and taxonomy of the vendor and of the product, and the newest Entrio alert on each record it supplies (ADR 0059) |
| `feature.servicenow_name_write_back.enabled` | Off | Planning, and with `SERVICENOW_WRITE_BACK_MODE=apply` sending, each corrected name to an import set staging table of ServiceNow; `Name_Correction` then says `Written` once the dedicated fields hold it, and `Not held` or `Refused` with the reason when ServiceNow was sent it and does not; values ServiceNow has answered for are not sent to the record again until they change or one run in `dry_run` forgets them (ADR 0059) |
| `feature.vmware_azure_migrate.enabled` | Off | The VMware estate as an Azure Migrate appliance discovered it, read through Azure as the engine's own identity: alone, the virtual machines with their hosts, datastores and networks; beside vCenter, on each machine which reading it came from, its guest operating system version and support status, FQDN, addresses, VMware Tools status, disks, adapters and installed software, and beneath it its SQL Server instances, databases and web applications. The reports "VMware Guest Inventory" and "VMware SQL Server and Web Applications" and the viewpoint "VMware Guest Workloads" read them, and the Gold views `vw_vmware_machines_current` and `vw_vmware_installed_software_current` hold the machines and their software, for the exposure readers only, since they hold addresses and host names. Switching the flag on over an estate vCenter already filled keeps every component: it is matched by its name. A machine is one component for both readings when it belongs to the vCenter that is read, which is told by the vCenter's own instance UUID (vCenter 8.0 Update 1 or later) whatever name Azure Migrate has for it; only where that UUID cannot be had on either side is the name compared with the host of `VMWARE_VCENTER_URL`, and a vCenter under two names then shows each machine twice and the run warns (Runbook 20). While Azure Migrate cannot be read beside vCenter the workloads last read are kept, and so are the machines of other vCenters, with their datacenters, hosts, networks and datastores, marked as not read, until it is read again. Changing from vCenter to Azure Migrate alone removes the clusters and may replace components whose names differ between the readings. Needs `AZURE_MIGRATE_SUBSCRIPTION_ID` and the reader role of `examples/sample-estate/azure/azure-migrate-reader-role.json`, or the broader built-in `Azure Migrate Service Reader`. Clusters, vSphere tags and the security properties stay with vCenter's reading (ADR 0064) |
| `feature.vmware_azure_migrate_dependencies.enabled` | Off | Which server talks to which, from Azure Migrate's agentless dependency analysis of the last 30 days: a reference from each virtual machine to each machine it calls, and on the machine `VMware_Dependency_Status`, how many machines it calls and how many call it, how many addresses outside the estate are on either side, how many of the machines it calls are in another datacenter, and the ports, processes and addresses. The reports "VMware Server Dependencies" and "VMware Servers Talking Across Datacenters" and the viewpoint "VMware Application Dependency Map" read them, and the Gold view `vw_vmware_dependencies_current` holds each pair. A machine that says `Not reported` was not watched or its export was not read. A machine that carries `VMware_Dependency_Last_Read`, whether it says `Not reported` or its analysis is off and its peers reported calls of it, shows what was read of it that day joined by what every read since added, each machine or address once and every count counted from those, kept so that an export that was not read empties nothing: it is not a machine that calls nothing. A dependency that has ended leaves the counts, the lists and the Gold view with the next export that is read, and its reference leaves Ardoq after two whole reads in a row that do not list it; a reference drawn by hand is never removed, and a read that is not whole removes nothing. Needs the flag above and one permission that is not a read, `Microsoft.OffAzure/vmwareSites/exportDependencies/action`, as the role of `examples/sample-estate/azure/azure-migrate-dependency-export-role.json` holds it alone; the security architect decides whether the engine's identity is given it (ADR 0064) |
| `feature.lucidchart_design_workspace.enabled` | Off | The `lucidchart` workspace holds the architects' C4 designs only, shared with no other source; each design element says whether it runs, and the differences from the running estate are listed (ADR 0065) |
| `feature.servicenow_ai_control_tower.enabled` | Off | Reading the AI Control Tower tables through the ServiceNow connector (ADR 0030); the default table names were read on a live instance, and an instance without the product lacks them, so confirm them on yours first |
| `feature.servicenow_ham.enabled` | Off | Reading Hardware Asset Management (assets, models, life cycles, contracts and hardware CI classes) through the ServiceNow connector, and UC-15's hardware checks (ADR 0032); confirm the table names on the instance first |
| `feature.servicenow_sam.enabled` | Off | Reading Software Asset Management (software models, installs, entitlements, compliance results, reclamation and SaaS subscriptions), and UC-15's licence checks (ADR 0032); confirm the table names first |
| `feature.servicenow_vr.enabled` | Off | Reading Vulnerability Response's vulnerable items, and those named of remediation tasks, application items and deferrals, and UC-16's checks (ADR 0032); confirm the table names first |
| `feature.servicenow_business_architecture.enabled` | Off | Reading the capability hierarchy with each capability's delivery model, value streams and their stages through the ServiceNow connector, and UC-18's checks (ADR 0046); confirm the table and column names on the instance first (`SERVICENOW_BA_*`) |
| `feature.servicenow_flow_relationships.enabled` | Off | Reading the CMDB's flow relationship types (`Receives data from::Sends data to`, `Exchanges data with::Exchanges data with`, `Connects to::Connected by`, `Connected by::Connects`) for the curated views of data flows (ADR 0074); nothing is added in Ardoq. Confirm the names in `cmdb_rel_type` of the instance first |
| `feature.servicenow_architecture_decisions.enabled` | Off | Reading the architecture decisions of ServiceNow, where each stands and what it governs, by references of the type `SERVICENOW_DECISION_REFERENCE_TYPE` (`Governs`); it also needs `SERVICENOW_DECISION_MARKER` (Runbook 39). What a decision says is never read |
| `feature.cloud_observed_connections.enabled` | Off | Which Azure application or virtual machine and which AWS, Google Cloud or OCI instance was seen to call what, read from Log Analytics, from VPC flow logs in CloudWatch Logs or in BigQuery and from VCN flow logs in OCI Logging, for the curated views of data flows (ADR 0080, ADR 0087); nothing is added in Ardoq and no log is switched on. Name the workspaces, log groups, datasets and logs first |
| `feature.datadog_observed_connections.enabled` | Off | Which service each workload of your Kubernetes clusters was seen to call, read from the traces Datadog APM holds, for the curated views of data flows (ADR 0089); nothing is added in Ardoq. The workloads need Datadog's service and environment labels. The endpoint is a public beta and no live organisation has been read. Runbook 41 first |
| `feature.github_dependency_reports.enabled` | Off | The libraries of each GitHub repository with their versions, in any language, from the report GitHub makes of its dependencies, for the curated views of how an application is built (ADR 0082); nothing is added in Ardoq |
| `feature.aws_ai_discovery.enabled` | Off | Listing the three Bedrock resource types in the AWS connector |
| `feature.ardoq_readiness_audit.enabled` | Off | The readiness check after every sync's pushes (ADR 0031); a failure is logged and the sync goes on |
| `feature.canonical_data_model.enabled` | Off | The canonical model, metric views and exceptions |
| `feature.merged_record.enabled` | Off | One component for the records the clouds, VMware, Ansible and ServiceNow hold of one thing, with the merged values and the source of each (ADR 0086); needs `feature.canonical_data_model.enabled`; list first what would be folded (Runbook 40) |
| `feature.environment_masking.enabled` | Off | Pseudonyms for sensitive values in every Ardoq environment but UAT and production (ADR 0061); needs the deployment's masking key, which the bootstrap makes |
| `feature.environment_masking_unmask_dev.enabled` | Off | Real values in DEV while it is on, for dashboard work that needs them; audited |
| `feature.environment_masking_unmask_qa.enabled` | Off | Real values in QA while it is on; audited |

Further reading: [Architecture-as-Code](architecture_as_code.md),
[Configuration](ardoq_sync_config_management.md),
[Runbooks](ardoq_sync_runbooks.md),
[Capability reference](ardoq_sync_capabilities.md),
[Non-functional requirements](non_functional_requirements.md),
[Testing](testing.md),
[ADR 0015](adr/0015-canonical-data-model-and-provenance.md) to
[ADR 0023](adr/0023-apptio-cloudability-tbm-finops-and-dq-exceptions.md),
[ADR 0031](adr/0031-automated-ardoq-use-case-enablement-and-readiness-governance.md),
[API guide](api/README.md).
