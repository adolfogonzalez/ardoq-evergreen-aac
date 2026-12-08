# Changelog

## 1.2.1 - 2026-12-07

### Highlights

- **Placement & Site/Host Rotation Ledger Hardening (ADR 0033):** Split ledger upkeep (`soaks`, enterprise-ID merge re-pointing, and retention) into `canonical/site_rotation_upkeep.py`; append batch placement first and replay any unfinished placed batches oldest-first before the current batch; filter out apparent moves caused solely by source reach changes (connector onboarding, added AWS regions, or transient source failures) or source-reader handoffs/merges; preserve single-batch `UNKNOWN` transitional placement from the workload's own prior active row without confirming or freezing open soaks; restrict zone classification to cloud availability zones and VMware clusters by `hosting_unit` source; and retain open or high-water soak rows across `CANONICAL_ROTATION_RETENTION_DAYS` so compliance posture remains invariant.
- **Dual-Volume Canonical Evidence & Category-Scoped Reads:** List signed `site_rotation` and `canonical_data_quality` envelopes from `CANONICAL_STAGE_PATH` when configured separately from `DBFS_BASE_PATH` (verifying `signed` strictly against `CANONICAL_EVIDENCE_SIGNING_KEY`), pin `feature.site_rotation_attestation.enabled` once per sync run (`PinnedRotationFlag`), deduplicate multi-region AWS Cloud Control reads exclusively for `AWS::S3::Bucket`, and scope `sync.read` evidence-by-ID queries directly to the `site_rotation` category.
- **Runtime Trust-Boundary & Tracked-File Hygiene Guards:** Add isolated-subprocess import verification ensuring `ardoq_sync.api.app` loads no sync-engine or connector client modules, expand `SmallModuleSizeTest` (<400 lines) across all 12 ServiceNow asset/VR and placement/rotation modules, and check 100% of git-tracked text/config files for strict ASCII compliance.

## 1.2.0 - 2026-12-07

### Highlights

- **Active Workload Placement and Site/Host Rotation Attestation (ADR 0033):** Zero-extra-request active placement extraction (`active_state`, `hosting_site`, `hosting_unit`) across Azure, AWS, GCP, OCI, VMware, Ansible, IBM ACE, and ServiceNow behind `feature.site_rotation_attestation.enabled`; HMAC-signed `site_rotation` evidence envelopes; append-only 7-year Gold placement and rotation ledgers (`fact_app_active_placement`, `fact_app_site_rotations`, `vw_app_site_rotation_compliance`, `mv_workload_rotation_posture`); offline `workload-rotation` policy rule; read-only `/api/v1/site-rotations` and `/api/v1/site-rotation-compliance` endpoints and MCP tools; and Ardoq `UC-17` posture stamping.
- **ServiceNow HAM, SAM, and Vulnerability Response (ADR 0032):** Opt-in ingestion behind `feature.servicenow_ham.enabled`, `feature.servicenow_sam.enabled`, and `feature.servicenow_vr.enabled` covering `Hardware Product Model`, `Hardware Asset`, `Software Entitlement`, and `SaaS Subscription` CSDM classes, CI folding, hardware serial-number canonical matching (`EXACT_NATURAL_KEY`), `Lifecycle_Posture` and `VR_Exposure_Posture` stamping, `intel.read` scope protection on `vr_*` fields, and `UC-15` / `UC-16` views and readiness checks.
- **Built-In Ardoq Registries, Use-Case Blueprint, and Readiness Governance (ADR 0031):** Default component-type and custom-field registries (`DEFAULT_TYPE_REGISTRY`, `DEFAULT_ATTRIBUTE_REGISTRY`) across all 15 synced workspaces, sync-time drift/dog-tag/AI governance posture stamping, read-only Ardoq report reader (`ArdoqReports`), offline blueprint generator (`--export-ardoq-blueprint`), live workspace discovery (`--discover-ardoq`), and pre-go-live / post-sync readiness auditing (`--audit-ardoq-readiness`, `--operation ardoq_readiness`, `GET /api/v1/ardoq-readiness`, and `get_ardoq_use_case_readiness`).
- **Enterprise AI Governance, ServiceNow AI Control Tower, and FINOS AIGF (ADR 0030):** ServiceNow AI Control Tower CSDM classes (`AI Product Model`, `AI Digital Asset`, `AI Function`, `AI Application`), Azure/AWS Bedrock/SageMaker/GCP Vertex AI resource classification, offline pinned FINOS AIGF v3 (`MI-01`..`MI-25`) `ai-governance` policy rule, `governed-rag-agent` reference architecture pattern, and Shadow AI / Unapproved AI exception detection (`UC-13`).

## 1.1.0 - 2026-12-03

### Highlights

- **FINOS CALM 1.2 & 1.3 Bundles, Enterprise Decorators, and Common Cloud Controls (ADR 0029):** Offline loader and projection of FINOS CALM 1.2/1.3 architectures and `ardoq-sync/*` decorators onto the C4 v2 schema validator, pinned FINOS Common Cloud Controls (`v2025.10`) NFR implication and drift/policy attribution, Mermaid `flows[]` sequence diagram generation, and rename-safe in-place Ardoq component updates via `CALM_Unique_ID`.
- **Read-Only Model Context Protocol Server (ADR 0028):** Standard-library + Pydantic MCP server (`ardoq-sync-mcp` over stdio and `POST /api/v1/mcp` behind `ARDOQ_API_EXPOSE_MCP=true`) exposing read-only tools, resources, and prompts over Unity Catalog governed views, signed evidence, and local C4/CALM repositories without importing sync-engine clients or credentials.
- **Immutable `EngineSettings`, Composed `SyncManager`, and Wheel Smoke Gates (ADR 0027):** Frozen `EngineSettings` dataclass with thread/context-scoped `Config` facade, `SyncManager` composition (`SyncRunState`, `TreeSyncRunner`, `SyncHandoffPublisher`), 500-operation self-contained batch chunking, 90% coverage floor, and isolated-venv wheel smoke tests in CI.
- **Lucidchart Connector and Lucid Standard Import Packages (ADR 0026):** Fifteenth source connector (`LucidchartConnector`) ingesting documents, pages, nested container groups, and shapes into the `Diagrams` workspace, plus deterministic `.lucid` Standard Import archive generation alongside Mermaid and Structurizr views.

## 1.0.0 - 2026-11-23

Initial production release of the `ardoq-sync` enterprise architecture synchronization, governance, and canonical data platform.

### Highlights

- **Multi-Source Discovery and Model-Tree Sync:** Connectors for Azure Resource Graph, AWS Cloud Control, GCP Cloud Asset Inventory, OCI Resource Search, VMware vSphere, ServiceNow CMDB, Entrio, Collibra, GitHub (with optional Dependabot CVE ingestion), IriusRisk (v2 projects and threat library), Ansible AWX, IBM App Connect Enterprise, IBM Sterling B2Bi, and Git-authored Architecture-as-Code.
- **Fail-Safe Promotion and Point-in-Time Recovery:** Promotion-order delivery (`PROD` first and alone, then `UAT`, `QA`, and `DEV` with bounded retries and drift detection), whole-read-or-fail pagination guards (ADR 0016), workspace context `customFields` validation and unsourced field clearing (ADR 0024), 20% deletion circuit breakers with 7-day grace periods, workspace archives with HTML ledgers, and atomic/phased restores (ADR 0014).
- **Executable Architecture, Threat Intelligence, Control-Plane API, and Canonical Medallion Pipeline:** JSON and strict-YAML C4 manifests and repositories (ADR 0017), reference architecture conformance (ADR 0012), GTI v3 and Microsoft Sentinel STIX enrichment (ADR 0002, ADR 0003), FastAPI control-plane API on AKS with Azure Managed Redis and Databricks job orchestration (ADR 0007..0011), and five-schema Unity Catalog canonical identity resolution with CSDM 5.0 dog-tags, Apptio/Cloudability TBM FinOps, six-dimension DAMA data quality, and persona Databricks Genie spaces (ADR 0015, ADR 0019..0023).
