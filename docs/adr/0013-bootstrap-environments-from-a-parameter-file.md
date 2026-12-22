# 0013. Bootstrap environments from a parameter file with Key Vault references

- **Status:** Accepted
- **Date:** 2026-11-07

## Context

A new environment needs some sixty API Management named values, a Terraform
variables file and an architecture repository before the first sync. Done by
hand, a typo in one of them surfaces only at run time, and the quickest route
(pasting tokens into a file or a prompt) puts secrets where they can leak.

## Decision

- **One parameter file per environment**, read by `scripts/bootstrap_platform.py`
  or built by its wizard. It is validated as a whole, with every problem
  reported by parameter path, before anything is written.
- **Secrets are Key Vault references only.** Each secret is
  `{"keyVaultSecretId": ...}` and becomes a Key Vault-backed named value
  (ARM `Microsoft.ApiManagement/service/namedValues`, API version `2024-05-01`,
  `properties.keyVault`). A literal value is rejected, and the wizard never asks
  for one. `SecretsManager` is unchanged: `listValue` resolves Key Vault-backed
  values like any other.
- **The generated files are derived, not authored.** The ARM template, the
  three-variable `.env` file and `terraform.tfvars` are regenerated from the
  parameter file; existing files are kept unless `--overwrite` is given.
- **Platform constants stay code.** The deletion breaker, soft-deletion period,
  schedule and batch limits may be restated in the file and are rejected if
  changed: a parameter would turn a reviewed safety control into a setting.
- **Standard library only**, so it runs before dependencies are installed, with
  its validators held to the platform's (tested for parity with
  `ardoq_sync.utils.security.validate_url`, `Config.load` and `variables.tf`).
- **Connectivity checks are opt-in** (`--verify-connectivity`): one
  `GET /api/v2/workspaces/{id}/context` per environment and workspace, with the
  token from `ARDOQ_API_TOKEN_<priority>` and redirects refused.

## Consequences

- API Management needs a managed identity with Key Vault Secrets User on the
  vault; with the vault firewall on, only its system-assigned identity works.
- A Key Vault rotation reaches API Management within four hours, or at once
  with a manual refresh; an unversioned identifier is needed for that.
- Workspace IDs are per source, not per environment, because the sync pushes
  the same IDs to every Ardoq environment; the parameter file follows the code.
- `SYNC_SCHEDULE_OWNER` stays with Terraform (ADR 0010) and is not generated.

## Notes

- **2026-11-08.** The connectivity check's `ARDOQ_API_TOKEN_<priority>` tokens are an explicit pre-deployment exception to the APIM-only secrets rule. The decision is
  unchanged: the script sends the tokens only to the validated Ardoq host, with
  redirects refused, and never writes or prints them.
- **2026-11-21.** The script is split into three files beside one another:
  `_bootstrap_schema.py` (constants, validators, `FIELDS`, loading and the
  cross-field checks), `_bootstrap_artefacts.py` (path containment, the
  generated files and the connectivity check) and `bootstrap_platform.py` (the
  wizard, the report and the command line), which puts its own directory on
  `sys.path` and re-exports every name of the other two. The decision is
  unchanged: all three use the standard library only, and a dry run is tested
  without site-packages on the path.
- **2026-11-22.** `_bootstrap_schema.py` is split again to stay under 1,000 lines:
  `_bootstrap_validators.py` (constants, errors and validators),
  `_bootstrap_fields.py` (sections, the environment, Azure, Ardoq and registry
  fields), `_bootstrap_runtime_fields.py` (the Databricks, network, Kubernetes,
  API, feature flag, source, governance and scaffold fields) and
  `_bootstrap_schema.py` (`FIELDS`, loading and the cross-field checks).
  `bootstrap_platform.py` re-exports every name of all five, and `pyproject.toml` lists all five under mypy's strict flags while letting the six sibling files share internal helpers. The decision is unchanged.
- **2026-11-23.** `bootstrap_platform.py` imports only the names it uses, and
  tests read the others from the sibling module that defines them; the
  re-export block and its test are gone. The script creates only the
  directories it writes to (`.bootstrap/` and `infra/terraform/`) and the
  baseline repository, no empty copy of this repository's source layout. The
  decision is unchanged.
- **2026-12-06.** The ServiceNow fields move out of `_bootstrap_runtime_fields.py`
  into `_bootstrap_servicenow_fields.py`, which also holds the hardware asset,
  software asset and vulnerability response tables of
  [ADR 0032](0032-servicenow-ham-sam-and-vulnerability-response.md), so the
  runtime fields stay under 1,000 lines. `pyproject.toml` lists all eight sibling modules under mypy's strict flags while letting the nine files share internal helpers. The decision is unchanged: the new module uses the
  standard library only.
- **2026-12-15.** The procedure was followed against a live API Management
  instance and Key Vault. The template deployed and API Management resolved
  each reference, but it answers `listValue` for a named value that is a Key
  Vault reference with HTTP 400, so the sync could read none of the secrets
  this script writes. The sync now reads such a secret from the vault the
  reference names, as its own identity, which therefore needs Key Vault
  Secrets User on the vault (`src/ardoq_sync/settings_sources.py`). The
  decision is unchanged: a secret is still accepted only as a Key Vault
  reference.
- **2026-12-15.** The cloud sources were run against live accounts with the
  named values this script writes. It wrote none of the credentials the AWS,
  GCP and OCI connectors read, so each had to be added by hand, and it wrote no
  `AZURE_SUBSCRIPTION_ID` named value, so the Azure source read every
  subscription its identity could see. The parameter file now takes
  `sources.aws` (`accessKeyId`, `secretAccessKey`, `region`), `sources.gcp`
  (`serviceAccountJson`) and `sources.oci` (`tenancy`, `user`, `fingerprint`,
  `region`, `keyContent`), each secret as a Key Vault reference, and
  `azure.subscriptionId` is written as a named value as well as a Terraform
  variable (`scripts/_bootstrap_servicenow_fields.py`,
  `scripts/_bootstrap_fields.py`). The OCI settings it takes built a working
  OCI source against a live tenancy. The decision is unchanged.
- **2026-12-20.** The script gains two commands that write a secret,
  `--ensure-masking-key` and `--rotate-masking-key`, in a tenth file,
  `scripts/_bootstrap_masking.py` (ADR 0061). The masking key of a DEV or QA
  deployment is generated by the script and stored in Key Vault and in a
  Databricks secret scope, so that no person handles it; the alternative, a
  key made by hand or by Terraform, would put it in a shell history or a state
  file. The decision changes in this one respect: a secret a person supplies
  is still accepted only as a Key Vault reference and never passes through
  the script, and the one secret the script makes itself is held in memory
  between two requests, is never printed, logged or written to a file, and is
  not in its parameter file or its other output. The commands write nothing
  else and are refused without `--config`. The module uses the standard
  library only, over `https`, with redirects refused, a timeout and a bounded
  read. Its requests follow the documentation of the Key Vault REST API and
  the Databricks Secrets API and were run against fakes only.
