# Architecture-as-Code Alignment

## What This Repository Already Does

`ardoq-sync` is an inventory-to-Ardoq synchronization service, not a
general-purpose architecture repository or a GitHub Actions deployment pipeline.
It provides the Ardoq v2 batch client, idempotent model-tree upserts, workspace
metamodel checks, APIM-backed type and attribute registries, threat enrichment,
lifecycle/diff handling, and priority-ordered environment delivery. Its
connectors cover cloud, VMware vSphere, GitHub, Collibra, IriusRisk, and other
operational sources.

On top of that, the Architecture-as-Code path now covers:

- versioned manifests and modular repositories in JSON or strict YAML,
  including declared technologies, known CVEs and a risk register (schema
  version 2), closed against unknown keys and published as a JSON Schema for
  editors;
- FINOS CALM 1.2 and 1.3 documents and bundles, read offline, with enterprise
  data in `ardoq-sync/*` decorators, controls mapped to the FINOS Common Cloud
  Controls, flows drawn as sequence diagrams, and renamed elements kept on their
  Ardoq component;
- C4 levels, technologies, technology products and runtime facts published to
  Ardoq through the registries, and runtime links from deployment nodes to the
  cloud and VMware components they are;
- risk-as-code validation with an enforced mitigation policy;
- threat-intelligence enrichment from Google Threat Intelligence (GTI) and
  Microsoft Sentinel STIX feeds;
- signed, write-once evidence for every enrichment run;
- pull-request checks for risk links and exposure to exploited vulnerabilities.

The Architecture as Code - Syncing Requirements' metamodel-independent approach fits this design when component
types and attributes are supplied through the existing registries. Their
claims that the Batch API publisher and dynamic Ardoq views still need to be
built do not fit the current code: publishing already exists; Ardoq Discover and
viewpoint configuration live in Ardoq, outside this repository.

Every item in the Architecture as Code - Syncing Requirements and the
[Architecture as Code - Practice Requirements](https://aac.geon.se) is
tracked in the [control mapping matrix](control_mapping_matrix.md), which a test
keeps in step with the code. Design decisions are recorded in [docs/adr](adr/README.md).

## Manifest Contract

The opt-in `ArchitectureAsCodeConnector` adds checked-in JSON or YAML
definitions to the model-tree pipeline. It reads either a single manifest file
(`.yaml` and `.yml` as YAML, anything else as JSON) or, when the configured path
is a directory, a [modular repository](#modular-repository).
C4 levels are optional in a manifest and implied by folder in a repository; the
connector does not impose ArchiMate or TOGAF.
`TYPE_REGISTRY` maps manifest `type` values to component types in the target
workspace; manifest `fields` pass through as attributes. Parent-child links use
the configured containment reference. Explicit relationships carry an Ardoq
reference `typeId` and are emitted as typed references.

### Schema version 1

```json
{
  "schemaVersion": 1,
  "components": [
    {
      "id": "customer-portal",
      "name": "Customer Portal",
      "type": "Application",
      "description": "Customer-facing application",
      "fields": {"Lifecycle": "Active"},
      "relationships": [
        {"target": "customer-database", "typeId": "<Ardoq reference type>"}
      ]
    },
    {
      "id": "customer-database",
      "name": "Customer Database",
      "type": "Database",
      "parentId": "customer-portal"
    }
  ]
}
```

Replace the placeholder relationship value with a real reference type from the
target workspace. The mapper accepts a numeric ID or a label; verify which the
tenant accepts with the live contract test.

### Schema version 2

Version 2 accepts everything in version 1 plus the additions below. A version 1
manifest that uses them is rejected rather than silently ignored.

| Key | Where | Contract |
|---|---|---|
| `technologies` | component | Up to 50 entries of `{"name", "cpe"?, "version"?}`. Names use letters, digits, spaces, `.`, `_`, `+`, `/`, `-` (max 100), because they are embedded in a provider search filter. `cpe` must be a CPE 2.3 name. |
| `knownVulnerabilities` | component | Up to 200 CVE IDs, for example `CVE-2021-44228`. |
| `c4Level` | component | `Context`, `Container`, `Component`, `Code`, `DeploymentNode` or `InfrastructureNode`. |
| `nfr` | component | Non-functional requirements, below. |
| `external` | component | `true` for a system outside your boundary; it is drawn as external and may have no modelled children. |
| `exposure` | component | `internal`, `partner` or `public`; partner and public elements must document authenticated interfaces. |
| `runtime` | component | Deployment and infrastructure nodes only: the discovered resource the node is, below. |
| `risks` | top level | Risk records, below. |
| `deployments` | top level | Deployment mappings, below. |
| `interfaces` | top level | Interface declarations, below. |
| `repositories` | component | Up to 20 GitHub repositories (`"owner/name"`) that implement the element, below. |
| `threatModelComponents` | component | Up to 50 IriusRisk components that model the element, as `{"project", "component"}` referenceIds, below. |
| `implementsPattern` | component | `Context` and `Container` elements only: the [reference pattern](#reference-patterns) the system implements and which elements fill its roles, below. |
| `policyExceptions` | top level | Time-boxed policy waivers, below. |

### C4 levels

A component with a `c4Level` must have a parent at an allowed level. Parents
always exist and cycles are rejected, as for any component.

| Level | Allowed parent |
|---|---|
| `Context` | none, or `Context` (a boundary) |
| `Container` | none, or `Context` |
| `Component` | `Container` (required) |
| `Code` | `Component` (required) |
| `DeploymentNode` | none, or `DeploymentNode` |
| `InfrastructureNode` | none, `DeploymentNode` or `InfrastructureNode` |

A C4 element whose parent has no `c4Level` is rejected. Components without a
level are not checked, so version 2 manifests that predate C4 still load.

### Non-functional requirements

`nfr` is an object with any of these keys; others are rejected. On a container
or component it states a requirement; on a deployment or infrastructure node it
states what the runtime provides.

| Key | Type |
|---|---|
| `tier` | Business criticality, integer 1 (highest) to 3 |
| `rtoMinutes`, `rpoMinutes` | Integer, 0 to 525,600 |
| `backupRetentionDays` | Integer, 0 to 3,650 |
| `multiZone`, `encryptionAtRest`, `encryptionInTransit`, `monitored` | `true` or `false` |

### Deployment mappings

`{"elementId", "nodeId", "typeId"?}` maps a `Container` or `Component` onto a
`DeploymentNode` or `InfrastructureNode`. Each mapping becomes a reference from
the element to the node, typed by `typeId` or, if omitted,
`ARDOQ_REFERENCE_TYPE_CONNECTS`. A pair can be mapped once.

### Interface declarations

| Key | Contract |
|---|---|
| `id` | Unique; same rules as component IDs. |
| `elementId` | A declared component. |
| `kind` | `api`, `event` or `protocol`. |
| `exposure` | `internal`, `partner` or `public`. |
| `protocol`, `authentication`? | Short labels, for example `HTTPS` and `OAuth2`. |
| `specPath`? | Relative `/`-separated path to an OpenAPI or AsyncAPI document. It is resolved against the manifest's directory or the repository root and must be a file inside it; a path with a symbolic link in any of its components is refused. |
| `tlp`? | `CLEAR`, `GREEN`, `AMBER`, `AMBER+STRICT` or `RED`. |

Interfaces are attached to their element's `ResourceNode.security_interfaces`
and NFRs to `nfr_requirements`. Neither is published as an Ardoq field; they are
inputs to the governance gates.

### Declared flows

A relationship may say what it carries, in an optional `flow` block (ADR
0074):

```json
{
  "target": "customer-api",
  "typeId": "<Ardoq reference type>",
  "flow": {
    "data": "Customer profile",
    "sensitivity": "CONFIDENTIAL",
    "style": "synchronous",
    "protocol": "HTTPS",
    "authentication": "OAuth2",
    "purpose": "Show a customer their profile",
    "direction": "both"
  }
}
```

| Key | Contract |
|---|---|
| `data`? | What moves, in one line of at most 200 characters. |
| `sensitivity`? | `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED` or `SECRET`. |
| `style`? | `synchronous`, `event`, `batch` or `file`. |
| `protocol`?, `authentication`?, `purpose`? | One line each, of at most 200 characters. |
| `direction`? | Which way the data moves, read from the element that declares the relationship: `from_to` (to its target), `to_from` (from its target) or `both`. |

Every key is optional, an unknown key is refused and so is an empty block. The
block is not published as an Ardoq field and changes no reference. The
curated model reads it: the relationship is a `RECORDED` flow in
`vw_data_flows_current` whatever its type, with what the block says. Without
`direction` the flow runs as its relationship type runs, and from the element
to its target where the type states no direction, as it did before the key
existed; a portal that asks an interface and is answered says `both`. The
protocol is shown as one of the closed list of
`src/ardoq_sync/data_flows/rules.json`, case ignored, or as `Other`, with the
text as it was written beside it in `flow_protocol_declared`. One target and
type of one component takes one block: a second fails the source, because
nothing says which of two statements of what a relationship carries holds. A
relationship without the block is the relationship it was. In a CALM
bundle the same block is the `flow` of a governance decorator, on a
`connects` or `interacts` relationship or on a CALM flow; a flow declared on
a CALM flow takes the protocol of the relationship it crosses unless the
decorator states one, and two decorators that declare different flows for
one relationship fail the source.

A `connects` or `interacts` relationship of a CALM bundle that no flow crosses
and no decorator says a flow of is not lost: `vw_data_flows_current` shows it as
`DECLARED CONNECTION`, with its protocol and with its data `Not reported` (ADR
0083), and the coverage of the application counts it. Say what it carries, in a
flow or a decorator, and it becomes a flow. A relationship of the platform's own
manifest is not shown this way, because its type is all it states.

### YAML and the published schema

A YAML file is read by `ardoq_sync.architecture.yaml_loader`, which accepts only
what JSON can express, so a YAML file and its JSON twin are the same model:

- anchors, aliases and tags (`&a`, `*a`, `!!str`, `!custom`) are refused, as are
  duplicate keys at any depth, keys that are not strings and a second document;
- plain scalars resolve as JSON's: `true` and `false`, `null` and `~`, integers
  and floats; `yes`, `no`, `on`, `off`, unquoted dates, `1:30`, `0x1F`, `012`,
  `1_000`, `.inf` and `<<` stay strings, so `multiZone: yes` fails as a
  non-boolean and `expires: 2026-12-31` passes the date check;
- an error names the file, line and column, never the text.

A modular YAML file may leave `schemaVersion` out, which means 2; an explicit one
must be `2`. JSON files and single-file manifests keep stating it.

Every object has a closed key list in both formats. A component may carry only
`id`, `name`, `type`, `description`, `parentId`, `fields` and `relationships`,
plus in version 2 the keys in the table above; a relationship only `target`,
`typeId` and `flow`; a manifest only `schemaVersion`, `components` and the version 2 lists.
Anything else, such as a misspelt `parentID`, fails with the file, the element
index and the allowed keys. Attributes for Ardoq belong in `fields`.

`examples/architecture-repository/.schema/architecture-v2.schema.json` publishes
the same contract as a Draft 2020-12 JSON Schema, closed on every object, and the
bootstrap seeds it into a new repository. Start a YAML file with
`# yaml-language-server: $schema=../.schema/architecture-v2.schema.json`, or map
the folders to it in the editor's `yaml.schemas` or `json.schemas` setting, and
unknown keys are flagged as they are typed. Which lists a folder accepts is the
loader's check; the schema is their union.

### Runtime bindings

`runtime` ties a deployment or infrastructure node to the resource a cloud
connector discovers, for [drift detection](#drift-detection):

```json
"runtime": {
  "provider": "azure",
  "resourceId": "/subscriptions/.../flexibleServers/psql-customer-prod",
  "resourceType": "microsoft.dbforpostgresql/flexibleservers",
  "properties": {"StorageEncrypted": true}
}
```

`provider` is `aws`, `azure`, `gcp`, `oci` or `vmware`. `resourceId` is the
identifier that provider's connector records: the Cloud Control identifier
(AWS), the ARM ID (Azure), the asset name (GCP), the OCID, or the vCenter
identifier (VMware: `vm-101` for a virtual machine, `host-10` for a host,
`domain-c8` for a cluster), which is unique within one vCenter. IDs compare case-insensitively and
two nodes cannot bind the same resource. `resourceType` and up to 50 scalar
`properties` are optional expectations checked as configuration drift.

During a sync the architecture tree is pushed after the AWS, Azure, GCP, OCI and
VMware trees, and each bound node is hydrated: it carries `runtime_provider` and
`runtime_resource_id` and, when the run discovered the resource,
`runtime_resource_name`, `runtime_region` and the resource's technology product
(below). A field the element declares in `fields` is never replaced.

### Runtime links

With `feature.architecture_runtime_links.enabled` and a dedicated numeric
`ARCHITECTURE_RUNTIME_REFERENCE_TYPE`, each sync makes the references of that
type from bound nodes to the components their providers pushed equal the
bindings, per target workspace and in every environment, described
`Realized by runtime resource`. Only the providers whose tree the run pushed are
reconciled, and only the links to their own components; a binding whose
resource the provider's tree lacks is unresolved and stops stale runtime links
being deleted in that workspace; a run whose architecture tree was not pushed
leaves every runtime link.

### Publishing C4 levels and technology products

`TYPE_REGISTRY` is tried as `<source>_<type>_<depth>`, then for a C4 element
`<source>_<c4Level>_<depth>` and `<source>_<c4Level>` (for example
`ArchitectureAsCode_Container`), then `<source>_<depth>`, so each level can have
its own component type while existing keys keep their meaning. These node values
are `ATTRIBUTE_REGISTRY` sources, behind any `fields` entry of the same name:

| Source key | Value |
|---|---|
| `c4_level` | The element's C4 level |
| `technologies` | Its declared technology names, sorted and comma-joined |
| `technology_product`, `technology_product_id`, `technology_category`, `technology_vendor` | Every discovered node that is an instance of a technology product, and runtime-bound nodes from their resource |
| `runtime_provider`, `runtime_resource_id`, `runtime_resource_name`, `runtime_region` | Runtime-bound nodes |

Bronze keeps each tree as read; only what is pushed carries these fields.

### Repository links

With `feature.architecture_repository_links.enabled` and a dedicated numeric
reference type in `ARCHITECTURE_REPOSITORY_REFERENCE_TYPE`, each sync makes the
references of that type from architecture elements to GitHub repository
components equal what the elements declare, in every Ardoq environment:

- Both ends are found by name, case-insensitively, and by the component type the
  type registry gives them in that environment, so a repository is never
  confused with a same-named library or language.
- A link whose end matches no component, or more than one, is skipped and
  reported; nothing ambiguous is sent.
- References whose declaration was removed are deleted, but only in a run where
  every declared link resolved. References of other types are never touched,
  which is why the type must be used for nothing else.
- Repositories outside the synced organisation (`GITHUB_ORG_NAME`) are skipped
  with a warning. Each run audits `cross_workspace_links.reconciled` with the
  reference type and counts, for this and for threat-model links.

### Threat-model links

```json
"threatModelComponents": [{"project": "badger-app", "component": "user-db"}]
```

With `feature.architecture_threat_model_links.enabled` and a dedicated numeric
`ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE`, each sync links an element to the
IriusRisk components it declares, with the same per-environment resolution and
deletion guard as repository links. `project` and `component` are IriusRisk
`referenceId`s. A declaration IriusRisk did not return in this run counts as
unresolved, so no stale link is deleted while a project is missing or the
IriusRisk read failed.

The IriusRisk connector builds the threat-model tree (project, component,
threats and countermeasures) through API v2 for the projects in
`IRIUSRISK_PROJECTS` only; with it empty, no tree is built. Names carry their
component and project (for example `SQL injection (User Database, Badger App)`)
because Ardoq upserts match on name within a workspace.

### AI governance

An element that is an AI system declares what governs it (ADR 0030):

```json
"aiGovernance": {
  "aiSystemId": "AIS-0042",
  "modelProductTrmp": "TRMP00031",
  "aiRiskTier": "High",
  "approvalStatus": "Approved",
  "guardrailsRequired": true,
  "humanInTheLoop": true,
  "groundingDatasets": ["claims-corpus"],
  "mcpServers": [{"name": "claims-tools", "authentication": "OAuth2", "elementId": "claims-mcp"}]
}
```

The keys are closed and each is optional, but a declaration sets at least one.
`aiRiskTier` is `Unacceptable`, `High`, `Medium` or `Low`; `approvalStatus` is
`Approved`, `Pending`, `Rejected` or `Unapproved`; `modelProductTrmp` is a
`TRMPnnnnn` key; `groundingDatasets` holds at most 100 IDs of other elements of
the model, none twice; `mcpServers` holds at most 100 servers with distinct
names, each with an `authentication` label and, optionally, the element that is
the server. The key is schema version 2 only. The tier, the status and the AI
system ID are also published as the fields `ai_risk_tier`, `ai_approval_status`
and `ai_system_id`. An element's `fields` may set one of those three only to
the value its declaration sets, in any case; may set `ai_model_family` only
beside a declaration; and may not set `ai_hosting_type`, which is `EXTERNAL`
for an `external` element that declares `aiGovernance`. Grounding datasets become `GROUNDED_ON` relationships in the canonical
model. The `ai-governance` rule checks the declaration
([Policy as code](#policy-as-code)).

### Rotation

A software system or container declares how often its workload must move, and
how long it must stay for the move to count (ADR 0033):

```json
"rotation": {
  "rotationGranularity": "site",
  "maxRotationIntervalDays": 180,
  "minSoakHours": 4,
  "rotationTargets": ["prod-eu-west"]
}
```

The keys are closed. `rotationGranularity` is `region`, `site` or `host` and
`maxRotationIntervalDays` is a whole number from 1 to 3650; both are required.
`minSoakHours` is a whole number from 0 to 8760 and `rotationTargets` holds from
1 to 20 IDs of deployment or infrastructure nodes of the model, none twice; both
are optional. The key is schema version 2 only, and a CALM node declares the
same block in its `ardoq-sync/governance` decorator. The values are published as
the fields `rotation_granularity`, `rotation_max_interval_days`,
`rotation_min_soak_hours` and `rotation_targets`, and the interval and the soak
replace the platform's defaults for that application when the rotation ledger
judges it. The four names are reserved whatever
`feature.site_rotation_attestation.enabled` says, though the block's fields
reach the tree only with it on: a model whose element sets one of them under
`fields` is refused, naming the element, as a free-form value would reach the
canonical model without the checks above. The block states an obligation;
whether it was met is read from the estate, never from the model. `nfr`,
resiliency profiles and drift detection do not read it. The `workload-rotation`
rule checks the declaration ([Policy as code](#policy-as-code)). The ledger
statements and the views that judge the declaration are still to be verified on
a live system; Runbook 31 and ADR 0033 list what.

### Policy exceptions

```json
{"rule": "nfr-resiliency", "elementId": "legacy-billing", "reason": "Migration to zone-redundant SKU in Q1.", "expires": "2027-03-31", "approvedBy": "architecture-review-board"}
```

An exception waives one [policy rule](#policy-as-code) for one element, or for
the whole model when `elementId` is omitted, until `expires`. Waived violations
are reported, not hidden. An expired exception, or one naming an unknown rule,
fails the gate. In a repository, exceptions live in `06-security/` files under
`policyExceptions`.

Each risk follows the risk-as-code model in the Architecture as Code - Practice Requirements:

```json
{
  "id": "RISK-0001",
  "category": "data-protection",
  "statement": "Exposure of confidential customer records through the portal.",
  "likelihood": "medium",
  "impact": "critical",
  "riskOwner": "customer-platform-team",
  "reviewCadence": "quarterly",
  "componentIds": ["customer-portal", "customer-database"],
  "controlRefs": ["policy/encryption-at-rest"],
  "exception": {"reason": "...", "expires": "2026-12-31", "approvedBy": "arb"}
}
```

- `likelihood` and `impact` are `low`, `medium`, `high` or `critical`.
- `reviewCadence` is `monthly`, `quarterly`, `semi-annual` or `annual`.
- `componentIds` must name components in the same manifest.
- **Mitigation policy:** a risk whose likelihood or impact is `high` or
  `critical` must cite at least one `controlRefs` entry or carry an `exception`
  that has not expired. An expired exception fails validation, so CI enforces
  the time bound.

Risks sync to Ardoq as a "Risk Register" branch: one `Risk` component per risk,
named by its ID so a reworded statement never creates a duplicate, referencing
each affected component. Risk attributes (`Likelihood`, `Impact`, `Risk Owner`,
`Review Cadence`, `Control References`, `Exception *`) map through
`ATTRIBUTE_REGISTRY`.

A repository's `10-standards/` catalogue syncs as a "Technology Catalogue"
branch: one `Technology Standard` per entry with `technology_status`,
`technology_cpe`, `technology_replacement` and `technology_owner`, and a standard
with a `trmp` carries it as its dog-tag (`dog_tag_trmp`), so the canonical
model's `EXACT_DOG_TAG` rule joins the standard to its ServiceNow Technology
Product. Each element
connects to the standards its technologies are, matched as the
`approved-technology` rule matches them, and carries `technology_catalog_status`,
the worst of approved, uncatalogued, deprecated and prohibited. Elements also
offer their own `nfr` (`nfr_tier`, `nfr_rto_minutes`, `nfr_rpo_minutes`,
`nfr_multi_zone`) and their unwaived policy findings (`policy_violation_count`,
`policy_violations`) to `ATTRIBUTE_REGISTRY`, so the Architecture Review Board's
dashboards in Ardoq read what the gate and the policy engine decided.

[`examples/architecture-as-code/manifest-v2.json`](../examples/architecture-as-code/manifest-v2.json)
is a complete, CI-validated example.

### Modular repository

When `ARCHITECTURE_AS_CODE_MANIFEST_PATH` is a directory, the connector reads it
as a C4 architecture repository. Every section is folded into one version 2
manifest and validated exactly like a single file, with errors naming the file.
[`examples/architecture-repository`](../examples/architecture-repository) is a
CI-validated example.

| Folder | Read | Contract |
|---|---|---|
| `01-context/` | `*.json`, `*.yaml`, `*.yml` | `{"schemaVersion": 2, "elements": [...]}`; level `Context`. |
| `02-containers/` | `*.json`, `*.yaml`, `*.yml` | As above; level `Container`. |
| `03-components/` | `*.json`, `*.yaml`, `*.yml` | As above; level `Component`, or `Code` if the element says so. |
| `04-deployment/` or `04-deployments/` | `*.json`, `*.yaml`, `*.yml` | As above with an optional `deployments` list; level `DeploymentNode`. Having both folders is an error. |
| `05-infrastructure/` | `*.json`, `*.yaml`, `*.yml` | As above; level `InfrastructureNode`. |
| `06-security/` | `*.json`, `*.yaml`, `*.yml` | `{"schemaVersion": 2, "risks": [...]}`. Other files, such as threat models, are kept but not read. |
| `07-interfaces/` | `interfaces.json`, `*.interfaces.json`, and the same with `.yaml` and `.yml` | `{"schemaVersion": 2, "interfaces": [...]}`. Other files, such as `*.openapi.yaml`, are the specifications that `specPath` points to. |
| `08-requirements/` | `*.md` | Optional front matter `id`, `title`, `status`, `elements`. Without a `title`, the first `# ` heading is used. |
| `09-decisions/` | `NNNN-title.md` | MADR records. The number is the ID; a `# ` heading is required; optional front matter `status` and `elements`. The review pack lists each decision by its number, title and status, tied to an application through the elements it names (ADR 0084); it is not sent to Ardoq. |
| `10-standards/` | `*.json`, `*.yaml`, `*.yml`, `*.md` | Technology catalogue: `{"schemaVersion": 2, "technologies": [...]}` or the first Markdown table, with `name`, `status` (`approved`, `deprecated` or `prohibited`), optional `cpe`, `replacement`, `owner` (a team, person or e-mail address) and `trmp` (the standard's ServiceNow Technology Product key, `TRMP` and five or more digits, unique across the catalogue; ADR 0024). Tables may have extra columns; JSON and YAML may not. Published to Ardoq as a `Technology Catalogue` (below). |
| `policies/` | `*.json`, `*.yaml`, `*.yml` | `{"schemaVersion": 2, "policies": [{"id", "description", ...}]}`. The remaining keys are the rule, validated by the policy engine. Other files, such as Rego, are kept but not read. |

Elements may set `c4Level` only to a level their folder allows; otherwise the
folder's level is used. Other top-level folders (`11-diagrams/`, `docs/`,
`scripts/`) are ignored. `README.md` files and names starting with `.` are
skipped everywhere, and other `.md` files are prose in the element folders. An
unexpected file type in an element or standards folder is an error, so a file
is never silently left out.

Requirements and decisions may list the `elements` they trace to; unknown IDs
are rejected. They, the catalogue and the policies are loaded for the
governance gates and are not published to Ardoq.

Markdown front matter is a flat subset of YAML: `key: value` lines and
`[a, b]` lists of plain items. Nested maps, block lists and multi-line values
are rejected: front matter labels a document, and declarations belong in the
declaration files. In YAML and JSON alike, a path holds one declaration file:
`orders.json` beside `orders.yaml` is an error, as is an ID declared in both.

### FINOS CALM

The connector also reads FINOS CALM, the Common Architecture Language Model
([ADR 0029](adr/0029-finos-calm-decorators-and-ccc-alignment.md)). A JSON or YAML
file whose document carries `$schema` is a CALM architecture, accepted only when
`$schema` is `https://calm.finos.org/release/1.2/meta/calm.json` or
`https://calm.finos.org/release/1.3/meta/calm.json`. A directory holding
`architectures/` is a CALM bundle; one that also holds a C4 element folder such as
`02-containers/` is refused as ambiguous. A CALM source is projected onto the
version 2 manifest and validated by the same validator, so every gate, drift
check, diagram and push below works on it unchanged.
[`examples/calm-architecture`](../examples/calm-architecture) is a CI-validated
bundle.

| Folder | Read | Contract |
|---|---|---|
| `architectures/` | `*.json`, `*.yaml`, `*.yml` | CALM architecture documents of one release. Node, relationship, flow, interface and decorator `unique-id`s are unique across the bundle, and a reference may cross files. |
| `decorators/` | `*.json`, `*.yaml`, `*.yml` | One CALM decorator per file (below). |
| `controls/` | `*.json`, `*.yaml`, `*.yml`, each decoded whether or not anything names it | Control-requirement and configuration documents, and at most one `pinned-urls.json` (or `.yaml`, `.yml`): `{"pinnedUrls": [{"url", "path"}]}`, an `https` URL a control names and the bundle file that stands for it. |
| `08-requirements/`, `09-decisions/`, `10-standards/`, `policies/` | As in a modular repository | Read for the governance gates. A requirement or decision traces to `unique-id`s. |

CALM's own keys are checked and every other key fails, also on nodes and
relationships, which CALM leaves open: enterprise data belongs in a decorator,
so the architecture files stay plain CALM for FINOS tooling. `metadata` is
accepted and not read. `options` relationships are refused; a published
architecture has made the choice a pattern leaves open.

**Nothing is fetched.** Every `$schema`, `requirement-url`, `config-url`,
`definition-url`, `detailed-architecture`, `required-pattern` and decorator
`target` resolves to a
pinned identifier, a CCC control URI of the pinned release
(`https://ccc.finos.org/catalogs/core/core/controls/v2025.10/CCC.Core.CNnn`), an
entry of `controls/pinned-urls.json`, or a relative path to a file inside the
source's root with no symlink on the way. Anything else fails the whole source.
`$id` and `adrs` entries are labels, an `https` URI or such a relative path,
and are never resolved.

**Projection onto C4.**

| CALM | C4 level | Ardoq type |
|---|---|---|
| `network` | InfrastructureNode | Network |
| A node others are `deployed-in`, or a node of a custom type holding runtime nodes | DeploymentNode | by its `node-type`, as for any node |
| `actor` | Context | Person (not external unless a decorator says so) |
| `system`, `ecosystem` | Context | Software System, Ecosystem |
| Any other node | Container, or Component or Code under its `composed-of` container | Service, Database, Web Client, Directory, Data Asset, or its `node-type` |

`composed-of` gives parents, `deployed-in` deployment mappings, and `connects`
and `interacts` `Uses` references. Node interfaces become interface declarations
on their node, never components; the protocol comes from a security decorator,
then the interface, then a `connects` relationship that lists the interface
among its destination's interfaces. Each
flow adds `Flows To` references between the containers, or systems, its
transitions connect, and is drawn as `11-diagrams/flow-<id>.mmd`, a Mermaid
sequence diagram. An element keeps the node ID
`architecture-as-code-<unique-id>` and carries the `unique-id` in
`CALM_Unique_ID`.

**Decorators.** A decorator has CALM's keys only (`unique-id`, `type`, `target`,
`applies-to`, `data`, and for CALM 1.3 targets `$schema` and `target-type`). Its
`$schema`, when set, is `https://ardoq-sync.internal/calm/decorator/v1/<type>.json`
or the published `https://calm.finos.org/release/1.3/meta/decorators.json`, alone
or with the pointer `#/defs/decorator`; neither is ever resolved. A file holds
one decorator or, as this platform's extension, an array of up to 1,000. The
`Uses` and `Flows To` reference types are the defaults of
`CALM_REFERENCE_TYPE_USES` and `CALM_REFERENCE_TYPE_FLOWS_TO`, which only the
sync reads; a governance decorator may set the type of a relationship or a flow. Two decorators may not set one key on one
element. A decorator of a type outside `ardoq-sync/*` is skipped and logged once
per type: only its `unique-id`, its `type` and any `$schema` (under
`https://calm.finos.org/release/1.2/` or `/1.3/`) are checked: it fails the
source only when its `unique-id` is malformed or names another element, or its
`$schema` lies outside the pinned CALM releases. A governance decorator's
`fields` and `nfr`
hold at most 100 keys each, its `referenceType` and its `flow` apply only to
`connects` and `interacts` relationships, its `flow` to a CALM flow as well, and the decorators of a source set at most 1,000,000
element keys in all.

| `type` | Applies to | `data` keys |
|---|---|---|
| `ardoq-sync/governance` | nodes | `dogTag`, `owner`, `criticality`, `sensitivity`, `fields`, `c4Level`, `componentType`, `external`, `exposure`, `nfr`, `repositories` |
| `ardoq-sync/governance` | relationships | `referenceType`, `flow` |
| `ardoq-sync/governance` | flows | `flow` |
| `ardoq-sync/runtime` | one deployment or infrastructure node | `provider`, `resourceId`, `resourceType`, `properties` |
| `ardoq-sync/security` | nodes | `technologies`, `knownVulnerabilities`, `threatModelComponents`, `risks`, `policyExceptions`, `interfaces` (per interface: `kind`, `exposure`, `authentication`, `protocol`, `tlp`) |
| `ardoq-sync/pattern-binding` | one solution | `id`, `roleBindings` keyed by `unique-id` |
| `ardoq-sync/ai-governance` | nodes | `aiSystemId`, `modelProductTrmp`, `aiRiskTier`, `approvalStatus`, `guardrailsRequired`, `humanInTheLoop`, `groundingDatasets`, `mcpServers` (per server: `name`, `authentication`, `elementId`); see [AI governance](#ai-governance) |

A risk without `componentIds` names the decorator's nodes, and a policy exception
without `elementId` is copied to each of them.

**Controls and the Common Cloud Controls.** A CALM control is a CCC control when
its `requirement-url` is a CCC control URI, or names a requirement document whose
`control-id` is one. On a node, `CCC.Core.CN01` requires `encryptionInTransit`,
`CN02` `encryptionAtRest`, `CN04` `monitored`, `CN08` `multiZone`, and `CN14`
`backupRetentionDays` when its configuration gives the days (an integer from 1 to
3650); an NFR the node declares otherwise fails the source. Other controls are
recorded and imply nothing. What an implied NFR proves depends on the node. On a
runtime node it is a declaration `nfr-resiliency` trusts, and the drift check
compares only CN02, CN08 and CN14 with what the provider reports; on any other
node it is published and no rule reads it. A declared control is evidence of
intent, not of enforcement.

Evidence names the controls a check compared. A violation's `cccControlIds` are
the controls of the capabilities it found missing (none when it compared none);
the policy report's are those of every capability compared, passed or failed;
its `declaredCccControlIds` list every control the CALM model declares. Each
resiliency drift finding carries its capability's control, and the
`v_evidence_drift_findings` and `v_evidence_policy_violations` views publish it
as `ccc_control_ids`
([control mapping](control_mapping_matrix.md#finos-common-cloud-controls-c1-c2-c4)).
Policies stay plain values: no Rego is evaluated.

**Controls and the FINOS AI Governance Framework.** A CALM control is an AIGF
mitigation when its `requirement-url` is a mitigation's page under
`https://air-governance-framework.finos.org/mitigations/`, with or without
`.html`, or names a requirement document of the bundle whose `control-id` is
`AIGF.MI-01` to `AIGF.MI-25`, the mitigations of the pinned release v3
(ADR 0030). An unknown page under that site or an unknown `AIGF.` identifier
fails the source; nothing is fetched. A cited mitigation implies no NFR: it is
recorded and listed in the policy report's `declaredAigfControlIds`. The
`ai-governance` rule is what checks a declaration, and a violation's
`aigfControlIds` name the mitigations of the check that found it
([control mapping](control_mapping_matrix.md#finos-ai-governance-framework-c1-c2-c4)).

**Renames.** Ardoq upserts a component by name, so a renamed element would
otherwise be re-created and the old component deleted 7 days later. Before the
upsert, each environment renames in place, by its own component ID, the component
whose `CALM_Unique_ID` matches a renamed element, when `CALM_Unique_ID` is a
writable field of the component's type, exactly one component of the source
carries the `unique-id` and the new name is free once the run's other renames are
made. Chains and swaps go in one batch. A component of the source whose
`unique-id` the model dropped gives up the name in exchange for the renamed
element's old one, and ages out under it; a component of the source that carries
another `unique-id` and keeps the name is taken over by the upsert and audited as
`ardoq.calm.name_taken_over`. When the
primary environment's rename fails, or cannot be planned because the field model
cannot be read while a rename is pending, the workspace's tree is not pushed that
run, and the next run tries again; a name renamed away stays marked even when the
push then fails or the deletion breaker trips
([architect guide, case 5](architect_operating_guide.md#case-5-renaming-a-synced-component-and-merging-it)).

**MCP.** FINOS publishes `@finos/calm-mcp` for authoring and validating CALM
against its meta-schemas. `ardoq-sync-mcp` answers a different question: what
this platform read and will publish. Its `inspect_architecture_model` tool adds
`flows` and `controls` sections for a CALM source and names the CALM release in
its summary.

### Validation

The loader rejects duplicate or unsafe IDs, missing parents and relationship
targets, malformed relationship IDs, parent cycles, hierarchies deeper than 100
levels, unsupported schema versions, unknown keys, duplicate keys in JSON or
YAML, the YAML constructs above, and manifests larger than 5 MiB or 10,000
components. Repositories also reject symlinks, files over
5 MiB, more than 5,000 files or 50 MiB in total, and folders nested more than
10 levels deep. A CALM source is held to the same budgets and, across all its
documents, to at most 10,000 nodes, 50,000 relationships, 1,000 flows and 100,000
flow messages, with 1,000 transitions a flow and 1,000 `adrs` a document; it
fails on a `composed-of` cycle.
Offline validation cannot prove that a reference type exists in a particular
Ardoq tenant.

## Threat-Intelligence Enrichment

For components that declare technologies or CVEs, the sync asks the enabled
providers what is known and publishes a "Threat Intelligence" branch in the same
workspace ([ADR 0002](adr/0002-threat-intel-in-the-architecture-workspace.md)):

```mermaid
flowchart LR
    C[Component] -->|declares| T[Technology / CVE]
    T --> GTI[Google Threat Intelligence]
    T --> SEN[Sentinel STIX tables]
    V[Vulnerability] -->|affects| C
    A[Actor / Campaign / Malware] -->|targets| V
    V -->|uses| K[ATT&CK technique]
```

- **GTI** finds vulnerability collections for each technology, or exactly for
  each declared CVE. For vulnerabilities GTI reports as exploited (`Reported`,
  `Suspected`, `Confirmed`, `Wide`) it adds the related threat actors,
  campaigns, malware families and ATT&CK techniques. If `GTI_THREAT_PROFILE_ID`
  is set, the profile's recommended threats are added too. Threat actors,
  campaigns and threat profiles require a GTI Enterprise or Enterprise Plus
  licence.
- **Sentinel** looks up the same CVEs in the STIX objects that its TAXII
  connector has imported, then the intrusion sets, actors, campaigns, malware
  and attack patterns that target or exploit them
  ([ADR 0003](adr/0003-read-sentinel-stix-through-log-analytics.md)).
  TLP:RED objects are withheld.
- **Matching.** With a `cpe`, a vulnerability matches only if one of its CPEs
  shares part, vendor and product. Without one, the provider's text search is
  trusted and the exposure is labelled a weaker `name` match. Versions are
  recorded but not range-checked, so every match needs a human version check.
- **Merging.** GTI and Sentinel records for the same CVE, or the same named
  actor, become one Ardoq component with an `Intel Sources` field. Non-CVE
  names carry a type suffix, such as `APT Example (Threat Actor)`, so they
  cannot collide with application names.
- **Raw indicators** (IPs, domains, hashes) are never requested; they belong in
  the SIEM.
- **Failure handling.** A provider error, an exhausted request budget or the
  50-technology lookup cap is logged, audit-logged and recorded, and the sync
  continues with the intel it has.

### Evidence

Every run that checked components writes a JSON evidence envelope under
`<DBFS_BASE_PATH>/evidence/threat_intel/`. It holds the run ID, the objects,
links, exposures and errors; a SHA-256 digest of the canonical content; and an
HMAC-SHA256 signature keyed with `HMAC_SALT_KEY`. Files are created with
`O_EXCL`, so evidence is never overwritten, and made read-only. Write-once is
not WORM: set an immutability policy on the storage account to meet retention
requirements (Jira EA-505).

### Pull-request checks

`ardoq_sync.architecture.pr_policy` treats a changed manifest, or any changed
file inside an architecture repository (`--repository`, default
`examples/architecture-repository` and `examples/calm-architecture`), as a
changed source. Changed paths are the output of
`git -c core.quotePath=false diff --name-only --no-renames`, relative to the
working directory: `--no-renames` lists a moved file under its old path as well,
so a decorator moved out of a bundle is still gated, and `core.quotePath=false`
keeps non-ASCII names unquoted. Paths,
manifest globs and directories are compared in one normal form, so `./arch`,
`arch/` and an absolute path to it are the same repository, and a
`--repository` outside the working directory is refused. It fails when:

- **Changed paths.** A changed path points outside the working directory, so
  it cannot be matched to a source.
- **Risk links.** The description cites no risk ID declared in the changed
  sources and has no line starting `No risk impact:` with a reason. The
  template in `.github/` prompts for this.
- **Policies.** A changed source breaks a [policy rule](#policy-as-code) at
  error severity. Each violation is annotated on the file that declares the
  element.
- **Policy changes.** A changed file inside a repository's `policies/` section
  changes the rules the gate itself evaluates the pull request with, so the
  description must also carry a line starting `Policy change:` with a reason of
  at least ten characters, for the reviewers who approve it.
- **Exceptions.** A risk exception or policy exception has expired.

Every failure is audited as `policy.violation`.

**Exposure check.** When the `INTEL_SNAPSHOT_PATH` repository variable points
  at an evidence file reachable from the runner, CI compares each manifest with
  it and annotates matches. It never calls GTI or Sentinel. It verifies the
  digest but not the HMAC, because the key is kept out of pull-request jobs; run
  `--signing-key-env` in a trusted job to check the signature. Use
  `--fail-on exploited` to block merges on exploited vulnerabilities.

```bash
python -m ardoq_sync.intel.exposure_check examples/architecture-as-code/manifest-v2.json \
  --snapshot /path/to/evidence.json
```

## Git Architecture Workflow

How this workflow fits beside Ardoq Scenarios and the synced Ardoq workspaces,
and what each sync then overwrites, preserves and deletes in mainline, is in the
[Architect operating guide](architect_operating_guide.md).

The C4 graphic's workflow, and the tool that carries out each step:

```mermaid
flowchart LR
    R[Requirement<br/>08-requirements/] --> B[Branch]
    B --> M[Update C4 model<br/>01-05, 07]
    M --> A[Add or update ADR<br/>09-decisions/]
    A --> PR[Pull request<br/>cites a risk ID]
    PR --> G{CI gates}
    G -->|pass| RV[Review]
    G -->|fail| M
    RV --> MG[Merge to main]
    MG --> P[Next sync run<br/>publishes to Ardoq]
```

| Step | What happens | Enforced by |
|---|---|---|
| Requirement | A requirement in `08-requirements/` names the elements it affects; unknown IDs fail. | `architecture/repository.py` |
| Update C4 model | Elements, deployments, interfaces and NFRs change in `01-context/` to `07-interfaces/`. | Loader validation in CI |
| Add or update ADR | A MADR record in `09-decisions/` with a status, naming affected elements if required by policy. | `adr-completeness` rule |
| Pull request | The description cites a declared risk ID or gives a `No risk impact:` reason, and a change to `policies/` gives a `Policy change:` reason. | `architecture/pr_policy.py` |
| Policy checks | Seven policy rules, expired exceptions, diagram freshness, and exposure to exploited CVEs against the last evidence snapshot. | `.github/workflows/ci.yml` |
| Review | Human approval. Not enforced: `main` is unprotected (ADR 0005, control P3). | Team practice |
| Merge and publish | Merged content reaches Ardoq on the next follow-the-sun run or an on-demand run. Pull-request jobs hold no Ardoq or provider credentials. | `ardoq-sync`, `tests/test_ci_workflow.py` |

After each sync, `ardoq-sync --drift` compares the merged model with the cloud
inventory, closing the loop from declared target to as-built.

## Governance Gates

### Policy as code

`ardoq_sync.architecture.policy_engine` evaluates a manifest or repository
against built-in rules. A policy in the repository's `policies/` folder selects
a rule by `kind` and may set `severity` (`error` or `warning`), `enabled` and the
rule's parameters. Parameters are plain values from fixed sets, never
expressions or patterns, so a policy file cannot make the engine run untrusted
logic. Unconfigured rules run with their defaults; one policy per rule.

| Rule (`kind`) | Default | Checks | Parameters |
|---|---|---|---|
| `c4-structure` | error | Containers sit in a Context (software system); nothing is modelled inside an `external` system. Component and Code parents are enforced by the loader. | `requireContainerContext` |
| `naming-standards` | warning | Element IDs are lower-case kebab-case; siblings have distinct names. | |
| `approved-technology` | error | Every declared technology is in the `10-standards/` catalogue, matched by CPE product and otherwise by name, and not `deprecated` or `prohibited`. | `blockStatuses`, `requireCatalogued` |
| `interface-security` | error | Partner, public and external elements document interfaces; such interfaces name an authentication protocol, and APIs and events have a `specPath`. | `exposures`, `requireAuthentication`, `requireSpec` |
| `nfr-resiliency` | error | Critical elements (by `nfr.tier`, or named by a risk of a given impact) are deployed, and every node they run on provides the required capabilities and meets their `rtoMinutes` and `rpoMinutes`. Nodes inherit capabilities from their runtime parents. | `tiers`, `riskImpacts`, `requires`, `minBackupRetentionDays`, `checkRecoveryObjectives` |
| `pattern-conformance` | error | Each `implementsPattern` solution binds every mandatory role (`"1"`, `"1..*"`) to an element at an allowed C4 level and within its cardinality, declares each required relationship (a component's relationships count for its container), uses only the role's allowed technologies, and runs on nodes that meet the role's resiliency profile. A pattern missing from the library, or no library, is an error. With `enforceOnTiers`, every non-external software system whose most critical element (itself or a descendant) has one of those tiers must declare `implementsPattern`. Bound elements must belong to the solution's system; a pattern whose status is in `blockStatuses` fails, other non-approved statuses warn; allowed technologies must be approved in `10-standards/`. | `patternsDir`, `enforceOnTiers`, `blockStatuses` |
| `adr-completeness` | warning | Decisions have a MADR status; optionally accepted decisions name the elements they affect. | `requireElements` |
| `ai-governance` | error | For each element that declares `aiGovernance`: `guardrailsRequired` is true when its tier is a guardrail tier or its exposure is public, partner or external (`MI-03`, `MI-17`); `humanInTheLoop` is true when its tier is a human-in-the-loop tier (`MI-24`); an `Unacceptable` element is not `Approved`; every MCP server names an authentication, and not `none`, `no`, `n/a`, `anonymous`, `open`, `public` or `unauthenticated` (`MI-20`); every node hosting the element or one of its grounding datasets has `encryptionAtRest` (`MI-14`) and is `monitored` (`MI-04`), and in a model with a runtime layer each of them is mapped to a node; an external element is grounded on no dataset whose sensitivity label holds restricted or secret un-negated (`MI-01`, `MI-06`). Not evaluated when no element declares the key. | `guardrailTiers`, `humanInTheLoopTiers` |
| `workload-rotation` | error | Each software system and container whose `nfr.tier` is one of `tiers` declares a `rotation` whose granularity is allowed (and, for tier 1, one of `tier1Granularities`), whose interval is within its tier's, whose soak is at least `minSoakHours` and, with `requireAlternateTarget`, which names at least two targets (ADR 0033). `tiers` is empty by default, so the rule checks nothing until a policy file names tiers. | `tiers`, `maxRotationIntervalDaysByTier` (keys `tier1`, `tier2`, `tier3`; 180, 365, 365), `allowedGranularities`, `tier1Granularities` (`region`, `site`), `minSoakHours`, `requireAlternateTarget` |

Pattern-bound critical elements get a stricter `nfr-resiliency`; see
[The pull-request gate](#the-pull-request-gate).

A rule with nothing to check reports itself as not evaluated, for example
`approved-technology` without a catalogue or `nfr-resiliency` in a model with
no deployment layer, rather than passing or failing silently.

```json
{
  "schemaVersion": 2,
  "policies": [{
    "id": "critical-systems-resilient",
    "description": "Critical systems must be multi-zone, encrypted, monitored and backed up.",
    "kind": "nfr-resiliency",
    "tiers": [1],
    "riskImpacts": ["critical"],
    "minBackupRetentionDays": 7
  }]
}
```

```bash
python -m ardoq_sync.architecture.policy_engine --github \
  --patterns examples/reference-architectures examples/architecture-repository
```

CI runs it on every example. At sync time the connector evaluates the same
rules without blocking ingestion, audits each error as `policy.violation`, and
the run writes the report as signed evidence under
`<DBFS_BASE_PATH>/evidence/architecture_policy/` with the run ID.

### Drift detection

`ardoq_sync.architecture.drift` compares runtime bindings with the cloud
inventory the sync already wrote to Bronze (`aws_tree_raw.json`,
`azure_tree_raw.json`, `gcp_tree_raw.json`, `oci_tree_raw.json`,
`vmware_tree_raw.json`). It never calls a cloud API.

- **Phantom:** a binding whose resource is not in the inventory.
- **Shadow:** a discovered resource no binding claims. All are counted; the
  first 500 are listed.
- **Configuration:** a bound resource whose type, or a reported property,
  differs from the binding. Only AWS resources carry properties today.
- **Resiliency:** a bound resource whose observed multi-zone, encryption at
  rest or backup retention falls short of what the node declares in `nfr`
  (inherited from its runtime parents), raised to the resiliency profile of any
  [reference pattern](#reference-patterns) role it hosts. Each finding is
  `{"kind": "resiliency_drift", "elementId", "resourceId", "property",
  "expected", "actual"}` plus the provider, the `evidenceField` read, the
  `severity` and the patterns involved.

Which provider fields resiliency is read from, and how findings are graded, is
in [Live resiliency audits](#live-resiliency-audits).

A provider with no inventory file is listed as not evaluated, with each binding
it leaves out. The report also states every binding it did compare
(`bindingsCompared`), whatever was found of it, so that a reader can tell an
element that agrees from one the comparison never saw. Open ports are not
checked, because no connector collects network rules. Each run audits a
`drift.report` event with the counts, which reaches Cribl when forwarding is on.

```bash
python -m ardoq_sync.architecture.drift examples/architecture-repository \
  --inventory "$DBFS_BASE_PATH" --patterns examples/reference-architectures --fail-on-drift
```

In the sync runtime, `ardoq-sync --drift` does the same for the configured
`ARCHITECTURE_AS_CODE_MANIFEST_PATH` against `DBFS_BASE_PATH`, and also writes
the full report, resiliency findings included, as signed evidence under
`evidence/architecture_drift/`, reading the pattern library from
`REFERENCE_PATTERNS_PATH` when set; an unreadable library fails the run. With
`--fail-on-drift` it exits `3` on phantom, shadow or configuration drift or any
high resiliency finding, distinct from `1` for a failed run. Medium resiliency
findings are reported but do not change the exit code.

### Diagrams

`ardoq_sync.architecture.diagrams` generates Mermaid C4 views (system context,
containers per system, components per container, deployment per environment)
and a Structurizr DSL workspace from the validated model. Output is ordered by
element ID, so it is reproducible, and relationships are rolled up to the
nearest element visible in each view. Structurizr has no Code level and cannot
instance a component; those are omitted with a comment. The views are the same
whether the model's files are JSON, `.yaml` or `.yml`.

`workspace.lucid` holds the same views as a Lucid Standard Import package, one
page per Mermaid view, to import into Lucidchart as editable diagrams with
`product=lucidchart` as the import request's form field (ADR 0026, Runbook 25).
Boundaries are containers behind the elements they hold, external elements are
grey, and every element carries its ID, C4 level, technology and dog-tags as
custom data. The package is generated offline and is the same bytes on every run;
`--check` counts a package with the same `document.json` as current even when
another platform's zlib compressed it differently. Treat an imported copy as a
view and change the model here.

```bash
python -m ardoq_sync.architecture.diagrams examples/architecture-repository \
  --out examples/architecture-repository/11-diagrams --name "Customer Platform"
```

With `--check` it writes nothing and fails if the checked-in diagrams differ
from the model; CI runs it for the example.

`--products --inventory <dir>` draws the technology products of the staged
inventory instead (`ardoq_sync.architecture.product_diagrams`): a landscape with
one boundary per vendor, a container view per vendor, a view per product with
the products upstream and downstream of it, a Structurizr workspace, and its Lucid
package `products-workspace.lucid` with the landscape and one page per vendor. Given
the model's path as well, an element's relationships, repositories and
threat-model components are rolled up to the products it runs on, through its
`runtime` binding or the node it is deployed on.

```bash
python -m ardoq_sync.architecture.diagrams examples/architecture-repository \
  --products --inventory "$DBFS_BASE_PATH" --out products
```

## Reference Architectures & Resiliency Patterns

A reference architecture pattern is a reusable, versioned blueprint for a kind
of system: the building blocks it must have (roles such as `api_gateway` or
`database`), the relationships between them, the technologies each may use, and
a minimum resiliency baseline. Solutions declare which pattern they implement
and which of their elements fill each role. Conformance is then checked at
three points:

| Where | What | Blocks |
|---|---|---|
| Pull request | `pattern-conformance` checks structure, technologies and the declared infrastructure against the pattern; `nfr-resiliency` refuses to relax multi-zone or encryption for pattern-bound critical elements. | The merge |
| After a sync | `ardoq-sync --drift` compares the running cloud resources with the pattern's resiliency baseline. | Nothing, unless `--fail-on-drift` (exit `3` on high findings) |
| In Ardoq | Patterns, `ConformsTo` references and each element's conformance status are published. | Nothing |

The design is recorded in [ADR 0012](adr/0012-reference-architecture-patterns.md)
and specified in
[ADR 0012](adr/0012-reference-architecture-patterns.md).
Operators follow [Runbook 16](ardoq_sync_runbooks.md#runbook-16-authoring-reference-architecture-patterns-and-investigating-resiliency-drift).

### Authoring a pattern

1. Create `<library>/<pattern-id>/pattern.json` (or `<library>/<pattern-id>.json`)
   in the pattern library, `examples/reference-architectures/` in this
   repository. Start from
   [`resilient-web-api/pattern.json`](../examples/reference-architectures/resilient-web-api/pattern.json).
2. Name each building block's role in snake_case, give the C4 levels it may be
   modelled at, the technologies it may use (names as in `10-standards/`) and a
   cardinality: `"1"`, `"1..*"` or `"0..1"`.
3. List the relationships between roles. Use the same reference type the
   models use (`Uses` in the examples); `"required": false` marks one that is
   allowed but not mandatory.
4. Set `minimumResiliency` with every key, and a building block's
   `resiliencyProfile` where one role needs more (a database's RPO, say). The
   stricter value applies per key.
5. Check it loads and that the solutions using it still pass:
   ```bash
   python -m ardoq_sync.architecture.policy_engine \
     --patterns examples/reference-architectures examples/architecture-repository
   ```
6. Open a pull request. A change inside the library makes the gate re-check
   every architecture source, so a tightened pattern cannot silently break a
   solution that the pull request does not touch.

To make a solution implement it, add `implementsPattern` to its `Context` or
`Container` element, binding each element to a role (see the contract below),
and cite the change's risk or `No risk impact:` in the description as for any
architecture change.

### Reference patterns

A reference pattern is a reusable blueprint: named building blocks (roles),
the relationships between them, and a minimum resiliency profile.
`ardoq_sync.architecture.patterns.load_pattern_library` reads a library of
them, one pattern per file, `{"schemaVersion": 2, "pattern": {...}}`, of at most
5 MiB; symlinks, non-regular files and duplicate JSON keys are refused, and every
key is a plain value. The full contract and the remaining work are in
[ADR 0012](adr/0012-reference-architecture-patterns.md).

| Key | Contract |
|---|---|
| `id` | Same rules as an element ID. |
| `status` | Optional: `draft`, `approved` (default), `deprecated` or `retired`. |
| `extends` | Optional: the `id` of a parent pattern in the same library; see [Inheritance](#inheritance). |
| `name`, `category`, `version`, `description` | Name up to 200 characters; category up to 64; version `"1"`, `"1.2"` or `"1.2.3"`; optional description up to 2,000. |
| `buildingBlocks` | 1 to 100 of `{"role", "allowedC4Levels", "allowedTechnologies"?, "cardinality", "resiliencyProfile"?}`. Roles are snake_case (`api_gateway`); cardinality is `"1"`, `"1..*"` or `"0..1"`; up to 50 technology names, none meaning any. |
| `relationships` | Up to 500 of `{"sourceRole", "targetRole", "relationshipType", "required"?}` between declared roles; `required` defaults to `true`, and `false` marks a permitted relationship. |
| `minimumResiliency` | Required unless the pattern extends another (then inherited). Every key required: `tier` (1 to 3), `multiZone`, `encryptionAtRest`, `encryptionInTransit`, `monitored`, `minBackupRetentionDays` (0 to 3,650), `maxRtoMinutes` and `maxRpoMinutes` (0 to 525,600). A building block's `resiliencyProfile` has the same keys. |

`buildingBlocks` is required unless the pattern extends another.

### Inheritance

A pattern may extend one other pattern in its library, and may only tighten
what it inherits, so a solution that conforms to the child conforms to every
ancestor. The library resolves each chain root first and fails, naming the
child's file and the key, when a child:

- lowers `tier` or a boolean, shortens `minBackupRetentionDays`, or lengthens
  `maxRtoMinutes` or `maxRpoMinutes` in `minimumResiliency` or a block profile;
- redeclares a role with more C4 levels or technologies (or any technology
  where the parent lists some), or a wider cardinality (`"1..*"` and `"0..1"`
  may narrow to `"1"`);
- makes a required relationship optional;
- extends a `retired` pattern, itself, an unknown pattern, or forms a cycle;
- is more than 5 `extends` links from its root.

A child inherits every role, relationship and profile it does not redeclare,
and may add roles and relationships. Tightening a parent past a child's values
breaks the child, so the library fails to load until the child is raised too.
`examples/reference-architectures/regulated-web/pattern.json` extends
`three-tier-web` with shorter recovery objectives and longer retention.

### Solution bindings

A solution claims a pattern on its `Context` or `Container` element (or an
element without a `c4Level`). A container can implement a finer pattern inside
a system that implements a broader one, as `customer-api` does inside
`customer-platform` in the example:

```json
"implementsPattern": {
  "id": "resilient-web-api",
  "roleBindings": {
    "api-gateway": "api_gateway",
    "order-controller": "app_service",
    "order-cache": "cache",
    "customer-database": "database"
  }
}
```

Up to 1,000 bindings; each key must be a declared element and each value a
snake_case role. The `pattern-conformance` rule
([The pull-request gate](#the-pull-request-gate)) checks the binding against the
pattern library: a directory of `<id>.json` files and
`<id>/pattern.json` folders (a folder may also hold a README; anything else is
an error), at most 200 patterns and 50 MiB. The library comes from, in order:
`--patterns` on the policy engine, the pull-request gate or the drift CLI, or
the `REFERENCE_PATTERNS_PATH` named value at sync time and for `--drift`; else
the rule's `patternsDir`, a relative path resolved against the architecture
repository's root, wherever the engine runs. It must stay inside the repository
and pass through no symlink, so a policy file can name only a library its own
repository holds; a library kept elsewhere is passed explicitly. A change
inside the `--patterns` library makes the gate re-check every source.
[`examples/reference-architectures`](../examples/reference-architectures/README.md)
holds the example library.

At sync time the connector publishes each implemented pattern as a component
(type `Reference Pattern`, `TYPE_REGISTRY` key
`ArchitectureAsCode_Reference Pattern_0`) with one child per building block
(`ArchitectureAsCode_Pattern Building Block_1`). Bound elements carry
`pattern_id`, `pattern_role` and the solution's `pattern_conformance` after
exceptions, published through `ATTRIBUTE_REGISTRY`
([configuration](ardoq_sync_config_management.md)). The mapper adds a
`ConformsTo` reference, typed by `ARDOQ_REFERENCE_TYPE_CONFORMS_TO`, from each
bound element to its building block and from the solution to the pattern;
without that setting the references are skipped with a warning. An element
bound by two solutions keeps the innermost solution's binding (a container's
over its system's), since it refines the outer pattern; two solutions at the
same depth keep the first by solution ID, with a warning.

### The pull-request gate

`pattern-conformance` (default severity `error`) evaluates every
`implementsPattern`:

- **Roles:** every role is declared by the pattern; each `"1"` and `"1..*"` role
  is filled by at least one element at an allowed C4 level, and `"1"` and
  `"0..1"` roles by at most one.
- **Relationships:** every required relationship exists between the elements
  bound to its two roles. A component's relationships count for its container,
  as in the C4 diagrams.
- **Technologies:** each bound element uses only its role's allowed
  technologies.
- **Resiliency:** the infrastructure each bound element runs on (its own
  deployment mapping, or its nearest deployed parent's) meets the role's
  profile: tier, multi-zone, encryption at rest and in transit, monitoring,
  backup retention, RTO and RPO. The node's `tier`, inherited from its runtime
  parents, must be at least as strict as the profile's; a node with no tier
  fails.
- **Scope:** every bound element belongs to the solution's software system
  (the subtree of its nearest `Context` ancestor, so a container may bind a
  sibling database), or is a runtime node that system is deployed on.
- **Status:** a pattern whose status is in the rule's `blockStatuses` (default
  `retired`) fails; `draft` and `deprecated` otherwise warn.
- **Catalogue:** with a `10-standards/` catalogue, every technology a role
  allows must be `approved` in it.
- **Library:** a pattern missing from the library, or no library at all, fails.

Each result also carries a **resiliency score**, the share of resiliency checks
that passed (one per required capability, positive retention, RTO and RPO, per
node an element runs on), rounded down and with waived checks counted as
failed, and the **effective RTO**, the largest RTO those nodes state. Both are
absent without a deployment layer.

Each failure is a `pattern-conformance` violation annotated on the element's
file (or the solution's, for a missing role or relationship), and may be waived
by a time-boxed policy exception for `pattern-conformance`. The policy may set
`patternsDir` (a library directory inside the repository) and `enforceOnTiers`, which makes every
non-external system of those tiers declare a pattern, and `blockStatuses`. Each solution's result is
reported as `Compliant`, `Non-Compliant` or `Exempt` (every error waived) under
`patternConformance` in the report and the signed policy evidence, and audited
as `policy.pattern_conformance.evaluated`.

Elements bound to a reference pattern that are tier 1 or named by a
critical-impact risk get a stricter `nfr-resiliency`: multi-zone and encryption
at rest and in transit are checked whatever the rule's `tiers`, `riskImpacts`,
`requires`, severity or `enabled` setting, and a failure is waived only by an
unexpired exception that names the element; a model-wide exception does not
cover it.

### Live resiliency audits

`ardoq-sync --drift` checks that what is running matches what was declared. For
each deployment or infrastructure node with a `runtime` binding, the expected
values are the node's `nfr` (inherited from its runtime parents), raised to the
profile of every pattern role it hosts. They are compared with the cloud
inventory the sync already wrote; drift never calls a cloud API.

Resiliency is read only from fields verified against the provider's
documentation; connectors keep just those fields, bounded:

| Provider | Resource type | Field | Capability |
|---|---|---|---|
| AWS | `AWS::RDS::DBInstance` | `MultiAZ`, `StorageEncrypted`, `BackupRetentionPeriod` | Multi-zone, encryption at rest, retention in days. Cloud Control `list-resources` may omit them. |
| Azure | Any | `zones` (Resource Graph column) | Two or more zones is multi-zone; one is single-zone; none is not observable. |
| Azure | `microsoft.storage/storageaccounts` | `properties.encryption.services.*.enabled` | Encryption at rest. |
| Azure | `microsoft.documentdb/databaseaccounts` | `properties.backupPolicy` | Retention of a `Periodic` policy (hours / 24). `Continuous` is not observable. |
| GCP | `sqladmin.googleapis.com/Instance` | `settings.availabilityType` | `REGIONAL` is multi-zone, `ZONAL` is not. Read from Cloud Asset `versionedResources`. |
| GCP | `compute.googleapis.com/Disk` | `diskEncryptionKey` | A customer-managed or customer-supplied key. Without one, default encryption is not a field: not observable. |
| OCI | Any | | One availability domain per resource: not observable. |
| VMware | Any | | No resiliency field is read; HA and DRS on a cluster are recorded but not graded: not observable. |

A declared capability with no field is listed under `resiliencyNotObservable`
with the reason, never counted as compliant. A finding is `high` when the node
hosts a tier 1 element, an element named by a critical-impact risk, or a pattern
role whose profile is tier 1; otherwise `medium`.

Findings are written to the signed drift evidence with the field they came
from, and counted in the `drift.report` audit event (`resiliency`,
`resiliency_high`, `resiliency_not_observable`). RTO and RPO have no inventory
field, so they stay pull-request checks.

## Enablement

### Manifests

1. Store `ARCHITECTURE_AS_CODE_MANIFEST_PATH` in APIM as the path to the
   checked-in manifest, CALM document, architecture repository's root directory
   or CALM bundle's root directory, on the sync runtime's filesystem.
2. Optionally set `ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID`; otherwise the default
   `ARDOQ_WORKSPACE_ID` is used.
3. Enable the LaunchDarkly flag `connector.architecture_as_code.enabled` only
   after the manifest path and workspace are configured.
4. Add `TYPE_REGISTRY` entries keyed `<source>_<type>_<depth>`, for example
   `ArchitectureAsCode_Application_0`, `ArchitectureAsCode_Risk Register_0` and
   `ArchitectureAsCode_Risk_1`. Add `ATTRIBUTE_REGISTRY` mappings where field
   names differ from Ardoq field IDs.
5. Validate a manifest or repository without Ardoq credentials:
   `python -m ardoq_sync.connectors.architecture_as_code <manifest-or-repository-path>`.
6. For a CALM source, add a writable `CALM_Unique_ID` text field to the component
   types of the Architecture-as-Code workspace, so a renamed element keeps its
   component (above). Without it, a rename re-creates the component.

### Threat intelligence

See the [runbook](ardoq_sync_runbooks.md) for step-by-step enablement. In short:

1. GTI: store `GTI_API_KEY` (and optionally `GTI_THREAT_PROFILE_ID`,
   `GTI_REQUEST_BUDGET`) in APIM, then enable `feature.threat_intel_gti.enabled`.
2. Sentinel: grant the sync identity read access to the Sentinel Log Analytics
   workspace, store `SENTINEL_LOG_ANALYTICS_WORKSPACE_ID` (and optionally
   `SENTINEL_LOOKBACK_DAYS`), then enable `feature.threat_intel_sentinel.enabled`.
3. Add `TYPE_REGISTRY` entries for `ThreatIntel_Threat Intelligence_0` and
   `ThreatIntel_<Vulnerability|Threat Actor|Intrusion Set|Campaign|Malware|Attack Technique>_1`,
   and set `THREAT_INTEL_REFERENCE_TYPE_AFFECTS`, `_TARGETS` and `_USES` to
   reference types in the workspace. Unset reference types fall back to the
   configured Connects type.

The runtime must mount the architecture repository at the configured path. The
Databricks sync job (or `--continuous` where the API is not used) syncs at the
scheduled regional hours; this repository does
not deploy or publish on a Git merge event. CI needs no Ardoq or provider
secrets and must not publish unmerged pull-request content.

## Alignment Gaps and Backlog

| Capability | Status | Implementation boundary |
|---|---|---|
| Git manifest ingestion and PR validation | Done | Schema versions 1 and 2; every example validated in CI. Runtime path and flag need APIM and LaunchDarkly setup. |
| Risk-as-code with mitigation policy | Done | Elevated risks need controls or an unexpired exception. |
| PRs link risk IDs | Done | Enforced in CI for manifest changes. |
| Threat-intel ingestion (GTI, Sentinel STIX) | Done | Off by default; needs credentials, licences and flags. |
| Signed evidence | Done | Write-once files; WORM retention is a storage-account setting (EA-505). |
| Metamodel configuration | Configuration | Registries exist; workspace types, fields and reference types still need values. |
| Direct ServiceNow ADR approval lookup | Gap | No ServiceNow connector or API contract; repository ADRs live in `docs/adr/`. Do not hardcode ServiceNow into the sync core. |
| NIST resiliency (RTO/RPO) enforcement | Done | `nfr-resiliency` policy rule, enforced on pull requests. |
| Modular C4 repository ingestion | Done | `01-context/` to `10-standards/` and `policies/`; deployment mappings, interfaces and runtime bindings. |
| Policy as code and PR quality gates | Done | Seven configurable rules with time-boxed exceptions, enforced on pull requests and in CI. |
| Reference architecture patterns | Done | Pattern library, `implementsPattern`, the `pattern-conformance` gate, resiliency drift and publishing patterns, `ConformsTo` references and pattern attributes to Ardoq done ([ADR 0012](adr/0012-reference-architecture-patterns.md)), with inheritance, the resiliency score and effective RTO; the published shape is held against the Ardoq stand-in and is still to be shown on a tenant. |
| Deprecated-technology PR gate | Partial | Enforced against the repository's `10-standards/` catalogue; reading the catalogue from Ardoq needs a verified Ardoq search contract. |
| Architectural drift detection | Done | Against Bronze cloud inventory, including resiliency against declared and pattern NFRs from verified provider fields; open ports are not collected by any connector. |
| Generated C4 diagrams | Done | Mermaid, Structurizr and Lucid Standard Import (`workspace.lucid`), checked for staleness in CI; technology-product diagrams from the staged inventory with `--products`. |
| Ardoq Broadcasts, surveys, Discover dashboards, viewpoints | Gap | Configured in Ardoq, not in this codebase. |
| Merge-triggered production publish | By design | Merged content reaches Ardoq through the next follow-the-sun run, or an on-demand run (`ardoq-sync`, or `POST /api/v1/sync-runs`, which runs the Databricks sync job). |
| Governed read surface (Unity Catalog) | Done | Off by default; needs a volume, a SQL warehouse, grants and the flag (EA-902, EA-903). |
| Control-plane API | Partial | Contract, core, durable jobs, Databricks-job handlers, Unity Catalog reads (ADR 0009) and provisioning as code (EA-802, ADR 0010) and every planned operation with its read model (EA-806, ADR 0011) done; applying it per environment remains. |
| Protected branches | Accepted gap | Needs a paid GitHub plan ([ADR 0005](adr/0005-unprotected-main-branch.md)). |

### Repo-Aligned Two-Week Jira Plan

Stories marked **Done** were delivered in this repository; their acceptance
criteria are covered by tests or CI. Sprints 1 to 7 and 9 otherwise need
enterprise-side access, licences or Ardoq configuration. Sprint 8 is further
development in this repository. Stories that were decided, merged or not
needed were removed.

`EA-203` is open: `tests/test_contract_ardoq.py` checks the documented batch
request shape on a sandbox workspace, and has not been run against one.

**Sprint 1: Architecture manifest onboarding**

- `EA-101` Configure Ardoq metamodel mappings. Add workspace component and
  reference type IDs and `TYPE_REGISTRY`/`ATTRIBUTE_REGISTRY` entries, now
  including the Risk Register and Threat Intelligence types. Acceptance: manifest
  components, risks and intel nodes map to their intended Ardoq types, with no
  fallback type, in a test workspace.
- `EA-102` Establish the architecture manifest source. Mount a read-only
  checkout of the architecture repository's `main` branch for the runtime,
  configure APIM path and workspace values, and enable the LaunchDarkly flag in
  DEV. Acceptance: a DEV sync publishes the version 2 example, including its
  Risk Register; repeated syncs create no duplicates; only reviewed `main`
  content reaches Ardoq, with credentials kept outside pull-request jobs.
- `EA-103` Define architecture ownership and repository conventions. Decide who
  owns component IDs, risk IDs, technologies and CPEs, relationship types and
  review approval. Acceptance: conventions are recorded as an ADR and approved
  by the architecture team.

**Sprint 2: Pull request quality gates**

- `EA-201` **Done (repository).** Validate all architecture manifests and
  repositories in CI, including schema version 2, the risk mitigation policy,
  the policy rules and diagram freshness. Remaining: point the CI paths and the
  pull-request gate's `--repository` at the real architecture repository once
  EA-102 settles it.
- `EA-203` Run `tests/test_contract_ardoq.py` in a sandbox workspace. It has not
  been run against a tenant: the shape of a batch of upserts, the create and
  update operations a restore sends (assumption A9) and the custom field checks
  (A10 to A12) are all to be shown. Run it with a numeric reference type, once
  with a label if any reference type is configured by name, and again after any
  Ardoq API change. Acceptance: every check passes and its result is recorded in
  [What is proven](evidence.md).
- `EA-204` **Done.** Require risk links on pull requests that change manifests
  or architecture repositories. Acceptance: a change without a declared risk ID
  or a "No risk impact:" justification fails CI, as do policy errors and
  expired exceptions.
- `EA-205` Bind deployment and infrastructure nodes to discovered resources.
  Add `runtime` bindings for production nodes and schedule `ardoq-sync --drift
  --fail-on-drift` after a sync in each region. Acceptance: phantom and shadow
  counts reach Cribl as `drift.report`, and an alert fires when either grows.

**Sprint 3: Governance gates**

- `EA-301` Select and integrate the authoritative ADR source. Repository ADRs
  now exist in `docs/adr/`. Acceptance: decide whether ServiceNow remains the
  system of record for architecture ADRs; if so, document its approved,
  rejected and draft semantics and validate them in CI without adding vendor
  assumptions to `SyncManager`.
- `EA-302` **Done (repository).** Resiliency metadata and thresholds: `nfr` is
  schema-validated and the `nfr-resiliency` rule blocks pull requests. Remaining:
  agree the organisation's thresholds and record them in `policies/`.
- `EA-303` **Done (repository catalogue).** The `approved-technology` rule blocks
  deprecated, prohibited and uncatalogued technologies against `10-standards/`.
  Remaining: if Ardoq must be the catalogue's system of record, verify its
  search contract and fail closed when it is unreachable.

**Sprint 4: Ardoq stakeholder experience**

- `EA-401` Configure Ardoq Discover viewpoints and read-only access, including
  an ARB exposure viewpoint. Acceptance: ARB users can see approved
  architecture, dependencies and risks, and each component's affecting
  vulnerabilities with exploitation state and targeting actors.
- `EA-402` Configure dependency diagrams and matrices against the mapped
  model. Acceptance: views show typed relationships, including affects,
  targets and uses, and update after a successful sync.

**Sprint 5: Threat-intelligence enablement**

- `EA-501` **Done (repository).** GTI enrichment. Remaining: confirm the GTI
  licence tier covers threat actors, campaigns and threat profiles, and confirm
  the API quota supports `GTI_REQUEST_BUDGET` times four scheduled runs a day
  plus on-demand runs (ADR 0002 note).
  Acceptance: a DEV sync publishes GTI vulnerabilities linked to example
  components.
- `EA-502` **Done (repository).** Sentinel STIX enrichment. Remaining: grant
  the sync identity Log Analytics Reader on the Sentinel workspace and confirm
  the TAXII feeds of interest populate `ThreatIntelObjects`. Acceptance: a DEV
  sync merges Sentinel and GTI records for a shared CVE into one component.
- `EA-503` Obtain security sign-off for sending technology names to GTI.
  Acceptance: decision recorded as an ADR or an amendment to ADR 0002.
- `EA-504` Onboard CPEs for Tier 1 components. Acceptance: every Tier 1
  component's technologies carry a CPE, so its matches are `cpe`, not `name`.
- `EA-505` Apply WORM retention to the evidence container. Acceptance: the
  storage account enforces an immutability policy matching the longest
  applicable retention requirement; deletion before expiry fails.
- `EA-506` Publish the latest evidence snapshot to the CI runner. Acceptance:
  `INTEL_SNAPSHOT_PATH` is set, the exposure check annotates pull requests, and
  a trusted scheduled job verifies the snapshot's HMAC.

**Sprint 6: Threat-informed review**

- `EA-602` Decide when exposure blocks merges. Acceptance: agree the threshold
  for `--fail-on exploited` and enable it, or record why it stays advisory.
- `EA-603` **Done (repository).** Elements declare `threatModelComponents`; the
  IriusRisk connector reads threat models through API v2, and links are
  reconciled per environment. Remaining: list the projects in
  `IRIUSRISK_PROJECTS`, create the reference type, and turn the flag on.
  Acceptance: a reviewer sees IriusRisk countermeasures and GTI or Sentinel
  exposure on the same component.

**Sprint 7: Observability**

- `EA-701` **Done (repository).** Forward logs and audit events to Cribl
  Stream. Remaining: provision a Cribl HTTP/S (Bulk API) Source with TLS and an
  auth token, and store `CRIBL_INGEST_URL` and `CRIBL_AUTH_TOKEN` in APIM.
  Acceptance: events from a DEV run arrive in Cribl, with audit events under
  sourcetype `ardoq-sync:audit`.
- `EA-702` Route and retain audit events. Acceptance: a Cribl route sends
  `ardoq-sync:audit` to the security data lake with retention that meets the
  audit policy.
- `EA-703` Alert on destructive operations. Acceptance: `migration.purge.*`,
  `migration.delete.*`, `restore.*`, `threat_intel.provider.error`,
  `run.failure` and `policy.violation` events raise alerts to the owning team.
- `EA-704` **Done (repository).** Standardise logger naming and audit events
  across the codebase. Acceptance: every class logger follows the naming
  pattern, every destructive action is audited, and log text is ASCII.

**Sprint 8: Control-plane API** ([ADR 0007](adr/0007-api-control-plane.md), [API guide](api/README.md))

- `EA-801` **Done (repository).** API core: gateway middleware, mandatory
  idempotency, querying and pagination, jobs, the mobile dashboard, and the
  OpenAPI 3.1 contract with its contract test. Acceptance: every implemented
  route matches an `implemented` operation and the contract test passes.
- `EA-802` **Done (repository); ADR 0010.** `infra/terraform/` provisions the
  sync job, the API on AKS with workload identity, Azure Managed Redis with
  Entra ID and a private endpoint, the cursor secret, and the API in APIM with
  Entra ID token validation and a per-caller rate limit; CI validates it. The
  Entra ID app registration with the four scopes stays a prerequisite.
  Remaining: apply it per environment (Runbook 15). Acceptance: Runbook 15 passes
  in DEV.
- `EA-803` **Done (repository).** Durable jobs: `RedisJobStore` and
  `RedisJobQueue`, with leases and a recovery sweep (ADR 0009). Acceptance:
  jobs survive a restart and a second replica never runs the same job,
  covered by `tests/test_api_redis_jobs.py`.
- `EA-804` **Done (repository); revised by ADR 0009.** Real handlers: sync runs
  and purges run as the Databricks sync job, whose single concurrent run is
  the lock the API and the schedule share. Backups and restores followed in
  EA-806.
  Remaining: apply Runbook 15 in DEV and run `ardoq-sync-acceptance`.
  Acceptance: `POST /sync-runs` in DEV produces the same Ardoq result as a
  scheduled run, and a sync requested while another run is in progress gets
  `409 sync-already-running`.
- `EA-805` **Done (repository); revised by ADR 0008.** `UnityCatalogData`
  reads `v_sources` and `v_catalog_items` with parameterised SQL, checked
  against the in-memory repository by `tests/test_api_unity_catalog_data.py`.
  The read model has no first-seen time or exposure data, so `first_seen_at`
  is deprecated and the dashboard's exposure count is null. Original item:
  Data adapters: `Repository` and
  `OffsetRepository` implementations that query the Unity Catalog views
  (`v_catalog_items`, `v_sources`, `v_sync_runs`) through `SqlWarehouseClient`
  with parameterised SQL, never the engine's files. Acceptance: sources,
  catalog items and the dashboard return live data with unchanged responses,
  and the API's identity holds only `SELECT` on the views.
- `EA-806` **Done (repository); ADR 0011.** Resyncs, backups, restores,
  deletions, archives, the IriusRisk migration and intel enrichments run as the
  Databricks sync job, behind two workspace allowlists. Backups, sync-run
  results, evidence, environments and exposure and risk figures are read from
  a read model the engine publishes to Unity Catalog; manifest validations and
  exposure checks run in the API. Remaining: run each in DEV. Original
  item: build the remaining `planned` operations: resyncs, backups, restores,
  deletions, archives, sync run results, manifest validations, intel
  enrichments, exposure checks, evidence, IriusRisk migration and the web
  overview. Browse and reporting collections were
  removed from the contract and are served by Unity Catalog or Ardoq.
  Acceptance: each moves to `implemented` with its tests.

**Sprint 9: Governed read surface** ([ADR 0008](adr/0008-unity-catalog-read-surface.md))

- `EA-901` **Done (repository).** Publish catalogs to Unity Catalog Delta
  tables after each run, with atomic per-source loads, a run history table and
  three consumer views. Acceptance: tests prove values are bound as parameters,
  views omit payloads, and a failing source keeps its previous rows.
- `EA-902` Provision the schema, volume, SQL warehouse and sync-identity grants,
  and move `DBFS_BASE_PATH` onto the volume. Acceptance: Runbook 12 steps 1-4
  pass in DEV and the views return rows.
- `EA-903` Self-service access: an Entra ID group with an access package and a
  named approver, `SELECT` on the views only, and the schema's access request
  destination set to the approver. Acceptance: a new reader gains access
  without a change from the platform team.
- `EA-904` Alert on stale or lagging data: alert when `max(last_published_at)` in
  `v_sources` is older than 12 hours, when `unity_catalog.publish.failure`
  appears, or when a source's `ardoq_pending` is non-zero for two consecutive
  runs. Acceptance: NFR-SLO-08 is measured and alerting.

ServiceNow, NIST thresholds, Ardoq Search, Broadcasts and Discover stories
depend on enterprise-side API and model decisions; this repository alone cannot
complete them without their contracts and credentials.
