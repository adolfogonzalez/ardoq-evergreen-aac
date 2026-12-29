# ardoq-evergreen-aac

[![CI](https://github.com/adolfogonzalez/ardoq-evergreen-aac/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/adolfogonzalez/ardoq-evergreen-aac/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13%20%7C%203.14-blue)
![Coverage floor](https://img.shields.io/badge/coverage-%E2%89%A590%25-brightgreen)
![mypy](https://img.shields.io/badge/mypy-strict-blue)
![pyright](https://img.shields.io/badge/pyright-strict-blue)
![Ruff](https://img.shields.io/badge/lint-ruff%20%2B%20bandit-261230)
[![FINOS CALM](https://img.shields.io/badge/FINOS-CALM%201.2%2F1.3%20%7C%20CCC%20%7C%20AIGF-005A9C)](docs/architecture_as_code.md)
[![CSDM 5.0](https://img.shields.io/badge/ServiceNow-CSDM%205.0-62D84E)](docs/architect_operating_guide.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Architect Guide](https://img.shields.io/badge/guide-Architect%20Operating%20Guide-0A66C2)](docs/architect_operating_guide.md)

**Keep [Ardoq](https://www.ardoq.com/) continuously evergreen from live cloud, CMDB, engineering, security and Git-authored C4 / FINOS CALM Architecture-as-Code.**

Enterprise architecture repositories decay when diagrams are drawn by hand and never reconciled against production. `ardoq-evergreen-aac` closes the loop between **declared target architecture in Git** and **discovered operational reality** across an enterprise's sources -- enforcing offline policy-as-code gates on pull requests, detecting cloud and virtualisation resiliency drift, enriching models with active-exploit STIX threat intelligence, reconciling cross-source identity and TBM FinOps costs in a five-schema Unity Catalog medallion pipeline, and promoting validated graph updates safely across Ardoq environments (`PROD -> UAT / QA / DEV`).

### Platform Highlights

| Pillar | What Ships Out of the Box |
|---|---|
| **Feature-Flagged Connectors** | Azure Resource Graph, AWS Cloud Control (+ Bedrock/SageMaker), GCP Cloud Asset Inventory (+ Vertex AI), OCI Resource Search, VMware vSphere, ServiceNow CMDB (CSDM 5.0 + AI Control Tower + opt-in HAM, SAM & Vulnerability Response), GitHub (+ Dependabot), Collibra, IBM App Connect Enterprise, IBM Sterling B2Bi, Ansible AWX, IriusRisk (projects + threat library), Entrio, Lucidchart, Jira (projects + epics), Databricks (Unity Catalog + compute, on any cloud), Kubernetes (namespaces, workloads, Services + Ingresses of AKS, EKS, GKE, OKE or any cluster), a product reference built from the inventory (each technology product's instances, applications, neighbours + capabilities in use), and Git-authored Architecture-as-Code |
| **Executable C4 & FINOS CALM 1.2/1.3** | Strict JSON/YAML C4 repositories (`01-context/` to `10-standards/`, `policies/`) and offline FINOS CALM 1.2 & 1.3 bundles with enterprise `ardoq-sync/*` decorators, rename-safe `CALM_Unique_ID` Ardoq identity, and reproducible Mermaid, Structurizr DSL and Lucid Standard Import (`.lucid`) diagram generation |
| **Policy-as-Code & Resiliency Drift** | Offline deterministic policy engine (reference-architecture conformance, NIST RTO/RPO/multi-zone/backup resiliency, approved technology catalogue, interface authentication, ADR completeness, workload rotation, pinned FINOS Common Cloud Controls `v2025.10` and FINOS AI Governance Framework `v3` `MI-01`..`MI-25`) plus verified provider drift detection |
| **Fail-Safe Ardoq Promotion & Recovery** | Priority-ordered multi-environment sync (`PROD` first and alone, then concurrent `UAT`/`QA`/`DEV`), workspace `/context` `customFields` validation, human Survey-field write protection, 20% deletion circuit breakers with 7-day orphan grace windows, HTML-ledger workspace archives, atomic restores up to 5,000 operations and resumable topological phased restores above 5,000 |
| **Medallion Canonical Model, FinOps & DORA Rotation** | Five-schema Unity Catalog pipeline (`bronze`, `silver`, `canonical`, `gold`, `stewardship`) with `APMnnnnn`/`TRMPnnnnn` dog-tag & serial-number crosswalks, merge/split tombstones, Lakeflow attribute-provenance survivorship, Apptio/Cloudability TBM cost allocation, 6-dimension DAMA data quality scorecards, 7-year HMAC-signed site/host rotation ledgers, and 4 persona Databricks Genie spaces |
| **Zero-Engine-Secret API & Read-Only MCP** | Entra ID RS256-authenticated FastAPI control plane on AKS (RFC 9457 Problem Details, Lua-fenced Redis idempotency, Databricks job mutex) and a read-only Model Context Protocol server (`ardoq-sync-mcp` over stdio or `POST /api/v1/mcp`) structurally isolated from sync-engine clients and secrets |

Source connectors are discovered dynamically and gated behind OpenFeature flags,
one flag a source; the product reference and the architecture scorecards are
built from what the others read.

<!-- generated:source-names by python -m ardoq_sync.doc_tables -->
The 25 sources: Azure Resource Graph, AWS Cloud Control, GCP Cloud Asset, OCI
Resource Search, VMware vSphere, GitHub, Entrio, Collibra, IriusRisk, Ansible
AWX, IBM App Connect Enterprise, IBM Sterling B2Bi, ServiceNow CMDB,
Lucidchart, Databricks, Kubernetes, Product Reference Architectures,
Architecture Scorecards, HCP Terraform, Microsoft Entra ID, AWS IAM, Google
Cloud identity, Oracle Cloud identity, Jira, Architecture manifest.
<!-- /generated:source-names -->

Extracted inventory is diffed against a JSONL catalog in Databricks storage,
aged through a garbage-collection window, and pushed to one or more Ardoq
environments in priority order (PROD > UAT > QA > DEV).

Architecture-as-Code input, a single manifest, a modular C4 repository
(`01-context/` to `10-standards/`, `policies/`) or a FINOS CALM document or bundle
read offline with its decorators and Common Cloud Controls, adds declared technologies, known
CVEs, a policy-checked risk register, deployment mappings and NFRs. Policy-as-code
gates check it on every pull request, `ardoq-sync --drift` compares it with the
discovered cloud inventory, and C4 diagrams are generated from it. C4 diagrams of
the technology products the connectors discover, with their instance counts and
relationships, are generated from the staged inventory. Systems can
declare the reference architecture pattern they implement: the gate checks them
against it, and drift checks the running cloud resources against its resiliency
baseline ([docs](docs/architecture_as_code.md#reference-architectures--resiliency-patterns)). Elements can be
linked to the GitHub repositories and IriusRisk components that implement and
threat-model them. Optional threat-intelligence enrichment from Google
Threat Intelligence and Microsoft Sentinel STIX feeds links the vulnerabilities,
actors and ATT&CK techniques that apply to each component, and every run leaves
signed evidence. Logs and audit events can be forwarded to Cribl Stream.
Catalogs can be published to Unity Catalog, where people query governed views
instead of asking for file access. An opt-in canonical data model then gives
each real-world element one enterprise ID across sources. Every attribute
names the source it came from, merges and splits are recorded, and Gold views
never name a retired ID ([ADR 0015](docs/adr/0015-canonical-data-model-and-provenance.md),
Runbook 19).

Every connector but IBM B2Bi reads the proprietary dog-tag, the `APMnnnnn` Business
Application and `TRMPnnnnn` Technology Product a resource belongs to. The
ServiceNow connector brings the CMDB in, classified in CSDM 5.0, and links its
Discovery CIs to the cloud and VMware resources they name. The canonical model
allocates Apptio and Cloudability TBM spend to the entities that own it, keeping
unallocated spend, and lists every bad-data finding on the six DAMA dimensions in
`vw_data_quality_exceptions`, which `GET /api/v1/data-quality-exceptions` serves
([ADR 0022](docs/adr/0022-servicenow-cmdb-dog-tag-and-csdm-alignment.md),
[ADR 0023](docs/adr/0023-apptio-cloudability-tbm-finops-and-dq-exceptions.md),
Runbook 23).

AI is governed the same way, when an operator turns it on. Behind
`feature.servicenow_ai_control_tower.enabled` the ServiceNow connector reads the
AI Control Tower product models, digital assets and runtime AI CIs; the cloud
connectors' AI services are named as AI products, with the Bedrock types listed
behind `feature.aws_ai_discovery.enabled`. An architect declares `aiGovernance`
on an element, or through the CALM decorator `ardoq-sync/ai-governance`, and the
`ai-governance` policy rule checks it offline against the pinned FINOS AI
Governance Framework release v3, naming the mitigations on the signed evidence.
The canonical entity carries the AI risk tier, approval status, model family and
hosting type; three findings report shadow AI, unapproved AI that runs and
restricted data reaching externally hosted AI; and `mv_ai_governance_posture`
answers how much AI the estate runs, at what risk and cost
([ADR 0030](docs/adr/0030-servicenow-ai-control-tower-and-finos-aigf-governance.md)).
Its default tables were read on a developer instance on 2026-12-16; AI Control
Tower's own governance fields were not there, so confirm those before turning the
flag on.

Ardoq's twenty-six Enterprise Architecture use cases (fourteen baseline plus opt-in HAM/SAM, Vulnerability Response, Workload Rotation, Business Architecture, Application Identity, Cloud Security Findings, Internet Exposure, Architecture Scorecards, Kubernetes Cloud Footing, Vendor and Name Normalisation, Cloud Network Topology, and Design and Running Consistency) come with what each needs.
Built-in type and attribute registries cover all twenty-two workspaces, so the
published registries hold only a tenant's overrides. Each run also works out
drift for runtime-bound architecture elements, dog-tag status for the types that
carry an application or technology product tag, and AI governance posture for AI
components; each reaches a component only where the workspace holds the field
on its type. Ardoq's API offers no
documented way to create workspaces, fields, surveys, broadcasts, viewpoints or
dashboards, so the bootstrap writes a setup blueprint for people to follow
(`--export-ardoq-blueprint`), reads what each environment holds
(`--discover-ardoq`) and checks it against the blueprint
(`--audit-ardoq-readiness`), with read requests only. The job's
`ardoq_readiness` operation, or every sync behind
`feature.ardoq_readiness_audit.enabled`, signs the result as evidence that
`GET /api/v1/ardoq-readiness` and the MCP tool `get_ardoq_use_case_readiness`
serve
([ADR 0031](docs/adr/0031-automated-ardoq-use-case-enablement-and-readiness-governance.md)).
The report requests are not yet confirmed against a live tenant.

The Lucidchart connector reads every document a static Lucid API key can see,
as documents, pages, groups and shapes connected by their lines, with the
dog-tag, C4 level, owner, criticality and sensitivity their custom data declares;
a failed or partial read fails the source instead of deleting drawings. The C4
and product views are also written as Lucid Standard Import packages
(`workspace.lucid`, `products-workspace.lucid`), offline and byte-for-byte
reproducible, to open in Lucidchart as editable diagrams
([ADR 0026](docs/adr/0026-lucidchart-connector-and-standard-import-diagrams.md),
Runbook 25). Behind `feature.lucidchart_design_workspace.enabled` the
Lucidchart tree is the architects' C4 designs instead: it goes to an Ardoq
workspace no other source shares, each design element is compared with what
runs, joined on the dog-tag, and the differences are listed in Ardoq and in the
Gold views `vw_design_consistency_current` and `vw_design_comparison_current`. Ardoq's own Lucidchart integration
is configured beside it and called by nothing of the sync, and
`examples/lucid-design-kit` holds ready-made C4 shapes that already carry the
fields the comparison reads
([ADR 0065](docs/adr/0065-lucidchart-designs-in-a-workspace-of-their-own.md),
Runbook 35).

> **Architect Operating and Modeling Guide.** For Enterprise, Solution,
> Infrastructure and Data Architects: what the 6-hour sync overwrites, preserves,
> re-creates and deletes in Ardoq mainline, the guardrails that keep the 15
> synced workspaces clean, the workspace and CSDM 5.0 ownership matrix, a
> playbook per discipline, C-suite insights from the governed metric views and
> Genie spaces, and the ARB operating model.
> [Read the Architect Operating Guide](docs/architect_operating_guide.md) |
> [Download Raw Markdown (.md)](https://raw.githubusercontent.com/adolfogonzalez/ardoq-evergreen-aac/main/docs/architect_operating_guide.md)

## Architecture at a glance

```mermaid
flowchart LR
    SRC["Source connectors<br/>(feature-flagged)"] --> SM[SyncManager]
    SM --> DS[(JSONL catalog in Databricks storage)]
    SM --> LO["LifecycleOrchestrator<br/>diff + GC window"]
    DS --> LO
    LO --> MAP[ArdoqModelMapper]
    SM -->|model trees| TI["ThreatIntelEnricher<br/>GTI + Sentinel STIX"]
    TI --> MAP
    TI --> EV[(Signed evidence)]
    MAP --> CLI[ArdoqMultiClient]
    CLI -->|first| PROD[Ardoq PROD]
    PROD -->|on success| LOWER[Ardoq UAT / QA / DEV]
    DS -->|opt-in| UC[("Unity Catalog<br/>governed views")]
```

The [architecture guide](docs/ardoq_sync_architecture.md) covers each layer, the
security model and the testing strategy.

## Requirements

- Python 3.12+
- Azure API Management, which holds every secret (`SecretsManager` enforces it)
- An Azure identity with the roles listed under "Azure Access" in the
  [configuration guide](docs/ardoq_sync_config_management.md)
- A storage path for state and evidence, preferably a Unity Catalog volume
- A LaunchDarkly SDK key (feature flags are fail-safe: no flags, no run)

## Install

```bash
python -m venv .venv && source .venv/bin/activate

# Core runtime only
pip install -e .

# With the connector SDKs you actually use
pip install -e '.[aws,azure]'
pip install -e '.[all-connectors]'

# The control-plane API (FastAPI, uvicorn, PyJWT, redis) and the read-only MCP
# server, ardoq-sync-mcp, which needs the pydantic this extra installs
pip install -e '.[api]'

# Development (pytest, ruff, mypy, pyright)
pip install -e '.[dev]'
```

Connector extras are optional by design: each connector degrades to a no-op when
its SDK is absent, so you only install what you sync.

| Extra | Pulls in | Needed by |
|---|---|---|
| `azure` | `azure-mgmt-resourcegraph` | Azure connector |
| `aws` | `boto3` | AWS connector |
| `gcp` | `google-cloud-asset`, `google-auth` | GCP connector |
| `oci` | `oci` | OCI connector |
| `b2bi` | `SQLAlchemy` | IBM Sterling B2Bi connector |
| `api` | `fastapi`, `uvicorn`, `pyjwt[crypto]`, `redis`, `redis-entraid`, `psycopg[binary]`, `psycopg-pool` | The `ardoq-sync-api` control-plane API |

`azure-identity` and `azure-mgmt-apimanagement` are **core**, not extras: secret
retrieval goes through APIM on every run. So are `openfeature-sdk` and
`launchdarkly-openfeature-server`, because feature flags are fail-safe. The code
imports all four directly, so an installation without them cannot start.

## Try It Locally in 60 Seconds (No Cloud Credentials Required)

Every Architecture-as-Code loader, policy-as-code rule, diagram generator, offline CVE exposure gate, Ardoq blueprint exporter and read-only MCP tool runs locally offline from a fresh clone:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'

# 1. Validate modular C4 and FINOS CALM 1.3 architectures and run policy-as-code gates
python -m ardoq_sync.architecture.policy_engine \
  --patterns examples/reference-architectures \
  examples/architecture-repository \
  examples/calm-architecture

# 2. Generate reproducible Mermaid, Structurizr DSL and Lucid Standard Import (.lucid) views
python -m ardoq_sync.architecture.diagrams examples/calm-architecture \
  --out examples/calm-architecture/11-diagrams --name "Payments Platform" --check

# 3. Run the offline STIX threat-intelligence exposure gate against a signed snapshot
python -m ardoq_sync.intel.exposure_check examples/calm-architecture \
  --snapshot examples/threat-intel/example-snapshot.json --fail-on exploited --max-age-days 36500

# 4. Export the Ardoq metamodel & report setup blueprint of every workspace and use case
python scripts/bootstrap_platform.py \
  --config scripts/platform_parameters.example.json --export-ardoq-blueprint

# 5. Handshake with the read-only MCP server over the checked-in FINOS CALM architecture
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"demo","version":"1"}}}\n' \
  | ardoq-sync-mcp --architecture-path examples/calm-architecture
```

## Environment

Only the APIM coordinates come from the environment. Everything else is a named
value read from APIM.

```bash
export AZURE_SUBSCRIPTION_ID=...
export RESOURCE_GROUP_NAME=...
export APIM_SERVICE_NAME=...
```

For a new environment, `scripts/bootstrap_platform.py` generates these three
variables, every named value (secrets as Key Vault references) and the Terraform
variables from one parameter file, or from an interactive wizard (Runbook 00):

```bash
python scripts/bootstrap_platform.py --config ../dev.parameters.json --dry-run
```

## Usage

```bash
ardoq-sync                      # one full sync
ardoq-sync --sources Azure,AWS  # sync only these sources
ardoq-sync --verify-secrets     # check secret connectivity (values masked)
ardoq-sync --continuous         # backup + sync on the follow-the-sun schedule (until SYNC_SCHEDULE_OWNER=databricks)
ardoq-sync --backup             # back up every workspace
ardoq-sync --restore WS_ID 20240101T120000Z   # or 'latest'; add --environment N for a lower environment
ardoq-sync --migrate            # interactive workspace purge/delete wizard
ardoq-sync --migrate-iriusrisk  # push the IriusRisk threat library into Ardoq
ardoq-sync --archive-iriusrisk  # archive IriusRisk projects before decommissioning
ardoq-sync --reset-masking-names forget-departed-names   # accept the loss of the record of masked names (Runbook 34)
ardoq-sync --drift              # declared architecture vs the last synced cloud inventory
ardoq-sync --drift --fail-on-drift   # exit 3 on drift, including high resiliency drift
ardoq-sync --operation scheduled     # what the Databricks sync job runs (see below)
ardoq-sync --help
```

`python -m ardoq_sync.main ...` is equivalent to the `ardoq-sync` entry point.

`--operation` is the entry point of the Databricks sync job, which runs the
schedule and every operation requested through the API one at a time
([ADR 0009](docs/adr/0009-run-api-operations-as-a-databricks-job.md),
[ADR 0011](docs/adr/0011-complete-the-api-operations.md), Runbook 15):
`scheduled`, `sync`, `resync`, `purge`, `delete`, `archive`, `backup`,
`restore`, `iriusrisk_migrate`, `intel_enrich` and `accept_orphans`, with
`--workspace-id`, `--confirm`, `--backup-kind`, `--target`, `--environment`,
`--providers` and `--sources` as each needs. `scheduled` backs up and then
syncs, like one `--continuous` cycle.
Once Terraform has created that job it sets the APIM named value
`SYNC_SCHEDULE_OWNER` to `databricks`, and `--continuous` stops before its next
cycle.

`--migrate` and `--restore` are destructive. `--migrate` archives each workspace
in every Ardoq environment to Databricks storage, with an HTML ledger, before it
touches anything, then requires the action word typed back to confirm; the
archives are kept. `--restore` takes a UTC stamp in the backup filename format
`YYYYMMDDThhmmssZ`, or `latest`, and restores the highest-priority environment
unless `--environment` names another. A restore updates what the workspace
still holds in place, re-creates what it lost and deletes what was added: as
one atomic request up to 5,000 operations, or in bounded resumable phases
(splitting oversized subtrees into topological create slices) above 5,000
operations, resetting sync state only when the primary environment is restored.

### Control-plane API

```bash
export ARDOQ_API_JWT_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
export ARDOQ_API_JWT_AUDIENCE=<API application (client) ID>
export ARDOQ_API_JWKS_URL=https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys
export ARDOQ_API_CURSOR_SECRET=...   # at least 32 bytes, from your secret store
export ARDOQ_API_DEV_SEEDED=true     # development only: seeded data, stand-in jobs
ardoq-sync-api                       # serves on 127.0.0.1:8080
```

The [API guide](docs/api/README.md) covers the contract, the design rules and
every `ARDOQ_API_*` setting. Run it behind Azure API Management, and set
`ARDOQ_API_REDIS_URL` when running more than one replica. Production mode
(`ARDOQ_API_DATABRICKS_HOST` and the settings it requires) runs syncs and purges
as the Databricks sync job and reads from Unity Catalog. Without it the API
refuses to start unless `ARDOQ_API_DEV_SEEDED=true` asks for the in-memory
stand-ins and seeded data of development, and then says so at start-up.

### Deployment

`infra/terraform/` provisions an environment: the Databricks sync job, the API
on AKS with workload identity, Azure Managed Redis and the API's access
([ADR 0010](docs/adr/0010-provision-with-terraform-on-aks.md), Runbook 15). The
API image is built from `Dockerfile`. After a deployment, check it end to end:

```bash
ardoq-sync-acceptance --base-url https://<gateway>/ardoq-sync --scope api://ardoq-sync/.default
```

## Tests

```bash
pip install -e '.[dev]'
pytest                 # full unit suite; live contract tests require Ardoq
ruff check .           # lint
ruff format --check src tests scripts   # formatting
mypy                   # type check (paths come from pyproject.toml)
pyright                # the Pylance engine at the strict level, same settings as the editor
```

`pytest` reads `testpaths` from `pyproject.toml`, so no `PYTHONPATH` juggling is
needed once the package is installed in editable mode.

Alongside the unit tests, `tests/test_integration_pipeline.py` runs the whole
pipeline -- mapper -> chunked batch -> server state -> backup -> restore -- against a
stateful in-memory Ardoq.

> **Ardoq v2 contract verification.** Standard component and reference upserts,
> `customFields` updates, null field clearing and workspace context field lists
> were confirmed against a sandbox tenant on 2026-11-01 and 2026-11-22
> ([ADR 0024](docs/adr/0024-ardoq-custom-fields-checked-against-the-workspace-model.md)).
> Restore `create` and `update` batch shapes remain encoded as assumptions
> A1-A9 in `tests/_fake_ardoq.py` pending a live sandbox restore run
> (`tests/test_contract_ardoq.py`). See [docs/testing.md](docs/testing.md).

### Read-only MCP server

```bash
pip install -e '.[api]'              # the command needs pydantic, which the api extra installs
ardoq-sync-mcp --dev-seeded          # a Model Context Protocol server on stdin and stdout
```

`ardoq-sync-mcp` lets an assistant read the sources, the canonical entities with
the source of each attribute, the drift, policy and exposure findings of the
signed evidence, and the data quality exceptions. It only reads: it holds no
Ardoq token and no connector secret, and no tool starts an operation. The API
serves the same server at `POST /api/v1/mcp` when `ARDOQ_API_EXPOSE_MCP=true`,
behind the gateway and the `sync.read` scope
([ADR 0028](docs/adr/0028-read-only-mcp-server-over-governed-views.md),
[Runbook 26](docs/ardoq_sync_runbooks.md)).

## Documentation

| Document | Contents |
|---|---|
| [Architect operating guide](docs/architect_operating_guide.md) | How Enterprise, Solution, Infrastructure and Data Architects model in Ardoq Scenarios, Git and the source systems so mainline stays evergreen; what each sync overwrites, preserves and deletes; workspace ownership, CSDM 5.0 and survivorship; discipline playbooks, C-suite insights and the ARB operating model ([raw Markdown](https://raw.githubusercontent.com/adolfogonzalez/ardoq-evergreen-aac/main/docs/architect_operating_guide.md)) |
| [Full-platform implementation guide](docs/full_platform_implementation_guide.md) | Rebuilding and deploying the platform module by module, with verified code excerpts, starting from the bootstrap script |
| [Capability reference](docs/ardoq_sync_capabilities.md) | Everything the application does, traced through the code: every entry point, setting, flag, connector, rule, route and limit, and the behaviour the trace found that may not be intended |
| [Architecture](docs/ardoq_sync_architecture.md) | Layering, data flow, security model, testing strategy |
| [Runbooks](docs/ardoq_sync_runbooks.md) | Bootstrap a new environment, install, verify secrets, backup, restore, migration, Unity Catalog publishing, the API, policy gates, architecture drift, provisioning with Terraform, reference patterns and resiliency drift, orphaned components, hardened restore and paging upgrades, the canonical data model, connecting a VMware vCenter, technology-product diagrams, Genie spaces, ServiceNow and the dog-tag, Ardoq custom fields and catalogue keys, Lucidchart and its Standard Import packages, the read-only MCP server (Runbook 26), batch throughput and wheel upgrades (Runbook 27), AI Control Tower (Runbook 28), Ardoq readiness auditing (Runbook 29), HAM/SAM/VR (Runbook 30), and site rotation attestation (Runbook 31) |
| [Configuration](docs/ardoq_sync_config_management.md) | APIM named values and JSON registries |
| [Tagging strategy](docs/tagging_strategy.md) | The tags each platform's resources carry, and what the sync reads from them |
| [Architecture-as-Code](docs/architecture_as_code.md) | Manifest and C4 repository contract, Git workflow, governance gates, drift, diagrams, reference architectures and resiliency patterns, threat intel, and setup |
| [Control mapping matrix](docs/control_mapping_matrix.md) | Every Architecture-as-Code practice and where it is met, kept honest by a test |
| [API](docs/api/README.md) | Where reads belong, control-plane API conventions, OpenAPI 3.1 contract, Swagger UI viewer, failure-mode review |
| [Decision records](docs/adr/README.md) | Architecture decisions and their consequences |
| [Non-functional requirements](docs/non_functional_requirements.md) | Performance, reliability, security, data, observability and quality requirements, with where each is enforced |
| [Testing](docs/testing.md) | Suite layout, security assertions, contract verification |
| [What is proven, and how](docs/evidence.md) | For each source and major feature, whether it was tested offline, run on a warehouse or read live, on which date and record, and what still needs an Ardoq tenant |
| [Adding a source](docs/adding_a_source.md) | The steps to add a source, the judgements to make, and every source and workspace there is, kept true by a test |
| [Walkthrough](docs/ardoq_sync_walkthrough.md) | End-to-end tour of a sync run |
| [CHANGELOG](CHANGELOG.md) | Fixes, additions and known limitations |
| [CONTRIBUTING](CONTRIBUTING.md) | Setup, quality gates, branch and release workflow |
| [SECURITY](SECURITY.md) | Vulnerability reporting and security model summary |

## Layout

| Path | Contents |
|---|---|
| `src/ardoq_sync/settings_sources.py` | Where settings are read from: APIM named values for the sync, the environment for the canonical job |
| `src/ardoq_sync/entra_attributes.py` | The Ardoq fields, reports, use case, viewpoint, alerts and charts of Microsoft Entra ID, wanted only while its source's flag is on (ADR 0047) |
| `src/ardoq_sync/identity_attributes.py` | The product, use case, workspace role, fields and words every identity source shares, so one report reads Microsoft Entra ID's identities and AWS IAM's alike (ADR 0054) |
| `src/ardoq_sync/aws_iam_attributes.py` | The Ardoq fields, reports, viewpoint, alerts and charts of AWS IAM, wanted only while its source's flag is on (ADR 0054) |
| `src/ardoq_sync/gcp_identity_attributes.py` | The Ardoq types, fields, report, viewpoint, alerts and charts of Google Cloud identity and the fields only it writes, wanted only while its source's flag is on (ADR 0055) |
| `src/ardoq_sync/oci_identity_attributes.py` | The Ardoq component types, fields, reports, viewpoint, alert and chart of Oracle Cloud identity, beside the fields every identity source shares, wanted only while its source's flag is on (ADR 0056) |
| `src/ardoq_sync/entrio/` | The name exchange with Entrio, without a request of its own: the client of Entrio's published API and its data file, the settings, the portfolio file, the override file, the answers kept and their history, the vendor profile and the lifecycle dates (ADR 0061) |
| `src/ardoq_sync/entrio_attributes.py` | The Ardoq fields, reports, use case, viewpoint and charts of the name normalisation, wanted only while its flags are on (ADR 0061) |
| `src/ardoq_sync/engine_settings.py` | Every setting of a run as one immutable value, read from APIM and the JSON registries and passed to what the run builds (ADR 0027) |
| `src/ardoq_sync/data_architecture/` | What a data architect acts on, said on every data store: the rules file of store types, classification and owner tags and the jurisdiction of each region, the stamps, lakehouse lineage from Unity Catalog, and the fields and visuals they need in Ardoq |
| `src/ardoq_sync/declared_sources/` | Sources declared in a mapping file: the parser, the one reader, the files, HCP Terraform's among them, and the named steps a declared source runs beyond its listings |
| `src/ardoq_sync/cmdb_first/` | The map of data elements: for each one the ServiceNow CMDB table and column that is its system of record, or that only a connector holds it, and the sources that enrich it; with the loader that checks it |
| `src/ardoq_sync/security_findings/` | Cloud security findings: the mapping file that says where each cloud keeps a finding's parts, the four reads, the stamping of each resource and the fields and Ardoq visuals built from them |
| `src/ardoq_sync/application_build/` | The rules of how an application is built (ADR 0075): the levels of a build, the links to an application, the names two sources give one technology and the cloud resource types that report what they run; and the shape a repository's record carries its libraries in, with the words for what was not read (`libraries.py`, ADR 0082) |
| `src/ardoq_sync/impact_coverage/` | Impact and review coverage: the rules file that says which way a failure travels along each relationship type, how far a walk follows it, which sources answer each area of a review and which links between two sources the curated data holds, with the reader that checks it (ADR 0077) |
| `src/ardoq_sync/architecture_findings.py` | What the policy engine and the drift comparison found, as records the canonical model can hold (ADR 0079): the names of the fields, one record for each finding and one for each engine that says whether it was evaluated, built from signed evidence that `src/ardoq_sync/sync/staged_findings.py` reads back and verifies; the three Gold views that tie a finding to an application by identifiers are `src/ardoq_sync/canonical/architecture_findings_sql.py` |
| `src/ardoq_sync/architecture_decisions.py` | The words of the architecture decisions that govern an application (ADR 0084): the relationship `GOVERNS`, the states as they are shown, and the names of the fields. `src/ardoq_sync/connectors/servicenow_decisions.py` reads those of ServiceNow, `src/ardoq_sync/architecture/design_decisions.py` stages those of a design, and the Gold view that ties each to its applications is in `src/ardoq_sync/canonical/architecture_decisions_views.py` |
| `src/ardoq_sync/merged_attributes.py` | The two fields of a component that stands for the records of several sources (ADR 0086): the sources, and which of them supplied each value |
| `src/ardoq_sync/connectors/servicenow_withheld.py` | Which resource types a ServiceNow read may lack records of (ADR 0085): ServiceNow leaves out the rows an account may not read and still counts them, so nothing of a type that a short table gives is taken for gone |
| `src/ardoq_sync/review_pack/` | The rules of the review pack of one application (ADR 0078): `rules.json` names the six parts, the forty-four sections with the Gold view each reads, its columns and how its rows are found (by the application's key, by its ID, or by a set of IDs an earlier section returned), the sets of IDs with where each is read whole, what each section means when it is empty, the bounds, the thirty-seven question rules, and what the pack does not hold; `rules.py` checks it. The builder the API resource and the MCP tool share is `src/ardoq_sync/api/service/review_pack.py` |
| `src/ardoq_sync/masking/` | Masking of the Ardoq environments that are neither UAT nor production (ADR 0061): the file that says what is sensitive, the keyed pseudonyms, which environments are masked and what is refused, and the SQL of the masked Unity Catalog views; `sync/masked_client.py` is the one place where what is sent is masked, `sync/masked_forms.py` works out the form each name takes there, its pseudonym, the longer form of one two names share and the marks a masked component carries, `masking/text_patterns.py` holds the patterns free text is searched with, the same for the engine and the views, `masking/public_domains.py` the vendors' domains whose hosts are kept and the suffixes under which only the estate's labels are masked, `masking/departed.py` keeps the keyed record by which a name that left a tree stays masked, and `sync/masked_departed.py` reads and writes that record for the trees one environment is pushed |
| `src/ardoq_sync/hosting_exposure/` | The rules of where an application runs and what is exposed (ADR 0076): `rules.json` holds the hosting relations with their basis, the running sources, each provider's word for its account, the reasons of exposure in order, the internal host suffixes, the privilege levels, the identity sources and the kinds that are no identity; `rules.py` checks it when read and refuses it by name. The five Gold views built from it are in `canonical/hosting_exposure_views.py` and `canonical/hosting_exposure_sql.py` |
| `src/ardoq_sync/source_descriptors.py` | Every source and every Ardoq workspace, described once, with what each source is (its traits and provider); the lists of sources are built from it |
| `src/ardoq_sync/feature_manifest.py` | Every feature behind a flag, described once: its flag, the flag it needs, its product, and the attributes and types it gates; the lists the engine reads are built from the rows |
| `src/ardoq_sync/connectors/contract.py` | What the sync reads from a connector beside its records and tree: the `ReadReport` of what a read could not see, and the protocols of what single sources offer (ADR 0066) |
| `src/ardoq_sync/connectors/estate_reads.py` | The reads behind a flag that some connectors make, as abstract classes they extend: placement, the capability library, exposure, the network model and messaging |
| `src/ardoq_sync/sync/tree_steps.py` | The steps of the tree stage in the order they run, as one list (ADR 0066): `src/ardoq_sync/sync/tree_step.py` says what a step is, `src/ardoq_sync/sync/tree_stamps.py` and `src/ardoq_sync/sync/cmdb_steps.py` hold the steps, and each decides for itself which sources it applies to |
| `src/ardoq_sync/sync/tree_copy.py` | The tree as a source was read: the kinds a read could not see, kept from the last copy, and the Bronze and canonical copies; `src/ardoq_sync/sync/tree_threats.py` matches a tree against the threat library |
| `src/ardoq_sync/sync/link_steps.py` | The kinds of link between trees in the order the run reconciles them, as one list (ADR 0066) |
| `src/ardoq_sync/sync/merged_records.py` | One component for the records several sources hold of one thing (ADR 0086): `src/ardoq_sync/sync/merged_model.py` reads the matches and the merged values, `src/ardoq_sync/sync/fold_plan.py` decides whose component stays, `src/ardoq_sync/sync/merged_steps.py` runs it in the tree stage, `src/ardoq_sync/sync/merged_links.py` moves the references, `src/ardoq_sync/sync/link_authorship.py` tells a person's reference from the sync's, and `src/ardoq_sync/sync/merged_memory.py` keeps what the next run needs |
| `src/ardoq_sync/sync/push_order.py` | The order the trees are pushed in, read from the stage each source names in `src/ardoq_sync/source_descriptors.py` (ADR 0066); `src/ardoq_sync/sync/trees_so_far.py` is what the run tells a source built from the others' trees, which says itself why it cannot be built (`withhold_reason`) |
| `src/ardoq_sync/sync/run_switches.py` | The switches of a run that are no feature of a source (the aligner, its orphan deletion, clearing unsourced fields), asked for by what they do, so the runners name no flag (ADR 0066), and the flags a run reads once (ADR 0088) |
| `src/ardoq_sync/setting_parsers.py` | The names, defaults and parsers of the engine's settings |
| `src/ardoq_sync/config.py` | The `Config` facade over the settings in force, for code that is not handed any |
| `src/ardoq_sync/registries.py` | The JSON registries the sync and the canonical model map with, and their defaults |
| `src/ardoq_sync/doc_tables.py` | The tables of the guides that restate the code, written from it between two marker lines: the flags, the sources, the workspaces, the names of the sources and the evidence. `python -m ardoq_sync.doc_tables` rewrites them and `--check` fails with the difference when a page is stale (ADR 0066) |
| `src/ardoq_sync/evidence_records.py` | The evidence of each source and major feature, as pointers to the dated entries of the test guide, and the checks made on an Ardoq tenant; the tables of `docs/evidence.md` are written from it (ADR 0081) |
| `src/ardoq_sync/default_registries.py` | The built-in type and attribute registries for all twenty-two workspaces, which a published registry overrides key by key (ADR 0031), and the ServiceNow product that owns each asset and exposure entry (ADR 0032) |
| `src/ardoq_sync/kubernetes_attributes.py` | What a Kubernetes cluster says of itself and of the cloud it runs on, as data: the `kubernetes` product, the cluster's one structured field and the twelve Ardoq fields addressed by its paths, and the report, viewpoint and use case that show them (ADR 0052) |
| `src/ardoq_sync/messaging/` | The internals of the clouds' messaging and streaming services: the rules file that says what is read of each kind and the parser that refuses a secret or an unguarded address, the Azure, AWS and Oracle Cloud readers, the stamp that links a channel to its consumers and dead-letter target and says what was not read, and the fields, types and Ardoq visuals built from them (ADR 0062) |
| `src/ardoq_sync/openshift_attributes.py` | What an OpenShift cluster says of itself, and Azure of an Azure Red Hat OpenShift cluster, as data: the `openshift` and `openshift_cluster_manager` products, the one structured field and the 74 Ardoq fields addressed by its paths, the `Installed Operator` component type, and the reports, viewpoints and broadcasts that show them (ADR 0063) |
| `src/ardoq_sync/vmware_property_fields.py` | The names, values and Ardoq fields of what vCenter's Virtual Infrastructure JSON API says of virtual machines and hosts (ADR 0053) |
| `src/ardoq_sync/azure_migrate_fields.py` | The names, values, component types and Ardoq fields of what Azure Migrate's discovery says of a VMware estate: its virtual machines' guests, software, SQL Server and web applications, and the dependencies between its servers (ADR 0064) |
| `src/ardoq_sync/lucid_design_attributes.py` | The conventions of a C4 design drawn in Lucidchart, as data: the custom data keys, the kinds, the `Design_*` fields, the statuses and kinds of difference, and the owner of the comparison's records (ADR 0065) |
| `src/ardoq_sync/collibra_relation_rules.py` | The rules of `COLLIBRA_RELATION_TYPES`, as data: which Collibra relation types are read, what each means (containment, a data element's table, a flow) and its direction, the documented defaults, and what an asset says when nothing was found, reported or read (ADR 0073) |
| `src/ardoq_sync/main.py`, `src/ardoq_sync/cli_arguments.py` | The `ardoq-sync` entry point, and its command line and the checks an operation's arguments must pass |
| `src/ardoq_sync/models.py` | `ResourceNode`, the node every connector produces, with its C4 level and naming helpers |
| `src/ardoq_sync/csdm.py` | The ServiceNow CSDM 5.0 classes and domains the platform aligns to (ADR 0022) |
| `src/ardoq_sync/read_surface.py` | The names of what the API and the MCP server read (tables, views, evidence categories, the typed views' columns) and `run_started_at`, in a module that imports nothing of the package (ADR 0066) |
| `src/ardoq_sync/publish_target.py` | The deployment's publishing target, `ardoq` or `none` (ADR 0072): the setting's name and its two words, the reason an Ardoq operation is refused where nothing is published, and the mark that makes each target refuse the sync state the other wrote; a leaf the engine, the API and the MCP server share |
| `src/ardoq_sync/data_flows/` | How a flow or a connection between two things is known (ADR 0074): the rules file with the grade and direction of each relationship type, the sources that record flows, that observe connections and that state a grant, the shared services, the protocols and the bound on the applications of one end, checked on read; the fields a source states a flow, a declared flow and a grant in; and the three fields every reader of a cloud's logs states observed connections in, with their bounds and their words for what was not read (`observed.py`, ADR 0080), with the rules the readers of flow logs share: which end called (`port_rule.py`), which instance held an address (`interface_logs.py`) and how a log is named (`log_names.py`, ADR 0087); and `stated_hosts.json` with `stated_hosts.py`, the properties in which a cloud states the host name of a resource (ADR 0083). A leaf the connectors, the stamps and the Gold views of flows share |
| `src/ardoq_sync/catalog_identity.py`, `src/ardoq_sync/quality_bands.py`, `src/ardoq_sync/field_model.py`, `src/ardoq_sync/servicenow_vocabulary.py` | Leaf modules two layers share: a catalogue item's identity, content hash and grace period; the quality score bands; which fields a workspace's component types hold; the ServiceNow relationship types, ID shapes and cost words (ADR 0066) |
| `src/ardoq_sync/registry_validator.py` | Shape checks for the JSON registries |
| `src/ardoq_sync/migration.py` | `MigrationManager`: archives, renders and decommissions Ardoq workspaces in every environment |
| `src/ardoq_sync/connectors/` | One module per source system, including the opt-in Architecture-as-Code source; the ServiceNow connector's AI Control Tower, HAM, SAM and Vulnerability Response readers each have a module of their own (ADR 0030, ADR 0032), `active_placement.py` reads each source's active state, site and unit (ADR 0033), and `azure_connections.py`, `aws_connections.py`, `gcp_connections.py` and `oci_connections.py` read which cloud workload was seen to call which, from logs already collected (ADR 0080, ADR 0087), `datadog_connections.py` which service a Kubernetes workload was seen to call, from Datadog's traces, for the organisations `datadog_organisations.py` reads from the settings (ADR 0089), `oci_details.py` what Oracle Cloud states of a database, a bucket or a cluster beside its name, and `oci_buckets.py` what each Oracle bucket is set up to do (ADR 0090); `github_dependencies.py` and `github_sbom.py` read the libraries of each repository from the report GitHub makes (ADR 0082) |
| `src/ardoq_sync/architecture/` | C4 repository loading, technologies and CPE matching, risk-as-code, reference patterns and conformance, the policy engine, the pull-request gate, drift and resiliency detection, diagram generation for the model and for the discovered technology products |
| `src/ardoq_sync/intel/` | GTI and Sentinel clients, threat-intel enrichment, pull-request exposure check |
| `src/ardoq_sync/canonical/` | The canonical data model: Bronze and Silver cleanse, entity classes and identity resolution, tombstones, survivorship with attribute provenance and its Lakeflow pipeline, Gold reconciliation with the stored rows of the heavy views (`stored_rows.py`, and the one list of them in `stored_views.py`, ADR 0083), the orchestrator that runs them, and the settings its job reads from its environment |
| `src/ardoq_sync/sync/` | Ardoq client, mapper, diffing, lifecycle/GC, backup, orchestration, Unity Catalog publishing |
| `src/ardoq_sync/store/` | Atomic file I/O on Databricks storage, JSONL catalog streaming, signed evidence, SQL warehouse client |
| `src/ardoq_sync/api/` | Control-plane API: gateway middleware, idempotency, querying, jobs, domain routers |
| `src/ardoq_sync/mcp/` | The read-only Model Context Protocol server: the protocol, its tools, resources and prompts, the Gold view queries, and the stdin and HTTP transports (ADR 0028) |
| `src/ardoq_sync/utils/` | Security helpers, logging, Cribl log forwarding, feature flags and their keys (`flag_keys.py`), paged Microsoft listings (`microsoft_paging.py`), the one client of the Log Analytics query API (`log_analytics.py`) and of BigQuery's (`bigquery.py`), text from outside made one line, bounded or cut between words (`text.py`), GitHub workflow commands, typed narrowing of decoded JSON, hardware serial numbers as keys, whole numbers read from outside text as ASCII digits only (ADR 0066), exceptions |
| `tests/` | Test suite |
| `scripts/` | `bootstrap_platform.py`, its parameter schema (`_bootstrap_validators.py`, `_bootstrap_fields.py`, `_bootstrap_runtime_fields.py`, `_bootstrap_servicenow_fields.py` and `_bootstrap_schema.py`) and artefact (`_bootstrap_artefacts.py`) modules, the read-only Ardoq use-case commands (`_bootstrap_blueprint.py` and `_bootstrap_readiness.py`, ADR 0031), the masking key commands (`_bootstrap_masking.py`, ADR 0061), and its parameter template |
| `infra/terraform/` | The Databricks sync job, the API on AKS, Azure Managed Redis and the API's identity (ADR 0010), and the opt-in canonical job and pipeline with their own identity and warehouse (ADR 0015) |
| `typings/` | Type stubs for dependencies that ship no type information, read by mypy and pyright |
| `docs/` | Reference documentation |
| `examples/` | Sample manifests (schema versions 1 and 2), a C4 architecture repository with generated diagrams, a FINOS CALM bundle with decorators, controls and generated diagrams, a reference pattern library with a governed retrieval-augmented agent pattern, and a fictional threat-intel snapshot; all checked in CI |
| `schemas/` | Vendored JSON Schemas for Lucid Standard Import packages and FINOS CALM 1.2/1.3 meta-schemas (verified against `SHA256SUMS`) |

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
