# Ardoq Sync Module: Operational Runbooks

This document contains step-by-step instructions for performing key operational tasks with the `ardoq_sync` module. These runbooks are designed for developers, architects, and security engineers maintaining the platform.

---

## Runbook 00: Full-Platform Bootstrap and Environment Setup

Use this runbook once per environment (DEV, UAT, PROD), before Runbook 0 on a
new machine and before Runbook 15. It turns one parameter file into the API
Management named values, the Terraform variables and a baseline architecture
repository. The [full-platform implementation guide](full_platform_implementation_guide.md)
explains every component it configures. The script keeps its parameter schema in
`scripts/_bootstrap_validators.py`, `scripts/_bootstrap_fields.py`, `scripts/_bootstrap_runtime_fields.py`, `scripts/_bootstrap_servicenow_fields.py` and `scripts/_bootstrap_schema.py`, and writes its files through
`scripts/_bootstrap_artefacts.py`; run it from a checkout of this repository,
because the baseline repository's `.schema/architecture-v2.schema.json` is
copied from `examples/`.

**Inputs:** [`scripts/platform_parameters.example.json`](../scripts/platform_parameters.example.json),
copied outside the repository or to a git-ignored path. Its `$comment` keys
document each parameter.

**Before you start:**

1. Store every secret in Key Vault: the Ardoq token of each environment, the
   LaunchDarkly SDK key, the Entrio key, the evidence HMAC key, and the keys of
   each optional source you enable. Give the parameter file each secret's
   identifier **without a version**, so API Management picks up rotations
   (within four hours).
2. Give the API Management instance's managed identity **Key Vault Secrets User**
   on the vault (or Get and List secret permissions under access policies). If
   the Key Vault firewall is on, API Management must use its system-assigned
   identity: leave `azure.keyVaultIdentityClientId` out.
3. The identity that runs step 4 needs permission to deploy to the API
   Management resource group and to list secrets in the vault.
4. Give the sync's own identity **Key Vault Secrets User** on the vault as
   well. API Management does not return the value of a named value that is a
   Key Vault reference, so the sync reads each such secret from the vault. If
   the Key Vault firewall is on, it must admit the network the sync runs in.

**Steps:**

1. Validate without writing anything:
   ```bash
   python scripts/bootstrap_platform.py --config ../dev.parameters.json --dry-run
   ```
   Every problem is listed at once, by parameter path. A literal secret value,
   a non-Key Vault reference, an identifier outside its whitelist, a URL that is
   not `https`, carries credentials or points at a private address, a path with
   `..` or one that resolves outside the target directory, and any change to
   the 20% deletion breaker, the 7-day soft deletion or the 00/06/12/18 UTC
   schedule are all rejected.
2. Check each Ardoq environment and its reference types. The token is read
   from `ARDOQ_API_TOKEN_<priority>` (4 PROD, 3 UAT, 2 QA, 1 DEV) for this call
   only; it is never written or printed:
   ```bash
   export ARDOQ_API_TOKEN_4="$(az keyvault secret show --vault-name <vault> \
     --name <prod-token-secret> --query value -o tsv)"
   python scripts/bootstrap_platform.py --config ../dev.parameters.json --dry-run \
     --verify-connectivity
   unset ARDOQ_API_TOKEN_4
   ```
   A missing reference type names the workspace and the type: create it in the
   workspace model, or correct `ardoq.referenceTypes`.
3. Generate the files:
   ```bash
   python scripts/bootstrap_platform.py --config ../dev.parameters.json
   ```
   The report lists every file as `created` or `kept`. Existing files are kept;
   add `--overwrite` to regenerate them. Without `--config`, the same checks run
   as an interactive wizard that asks for Key Vault identifiers, never secret
   values, and saves the answers to `.bootstrap/platform_parameters.json`.
4. Create the named values:
   ```bash
   az deployment group create --resource-group <apim-resource-group> \
     --template-file .bootstrap/apim-named-values.json
   ```
5. Confirm the engine can read them (Runbook 1):
   ```bash
   set -a; . ./.bootstrap/ardoq-sync.env; set +a
   python -m ardoq_sync.main --verify-secrets
   ```
6. Provision the sync job and the API with the generated
   `infra/terraform/terraform.tfvars` (Runbook 15).
7. If the baseline architecture repository was seeded, replace its example
   elements and check it (Runbook 13):
   ```bash
   python -m ardoq_sync.architecture.policy_engine \
     --patterns examples/reference-architectures examples/architecture-repository
   ```

**Rollback:** delete the named values the template created (each has the
display name shown in `.bootstrap/apim-named-values.json`) and remove the
`.bootstrap/` directory and `terraform.tfvars`. Nothing is written to Ardoq.

---

## Runbook 0: Installation

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e .                      # core runtime
pip install -e '.[all-connectors]'    # plus every connector SDK
```

Only the APIM coordinates come from the environment; every other secret is an APIM
named value:

```bash
export AZURE_SUBSCRIPTION_ID=...
export RESOURCE_GROUP_NAME=...
export APIM_SERVICE_NAME=...
```

Once installed, `ardoq-sync <flags>` and `python -m ardoq_sync.main <flags>` are
equivalent; the runbooks below use the module form.

---

## Runbook 1: Verifying Secrets & Connectivity
Use this runbook to verify that the module can successfully retrieve secrets from Azure APIM and that all URLs are valid.

**When to use:**
- After rotating API keys in APIM.
- When setting up a new environment.
- If the sync is failing with `AuthenticationError`.

**Steps:**
1. Open the Databricks terminal or your local execution environment.
2. Run the following command:
   ```bash
   python -m ardoq_sync.main --verify-secrets
   ```
3. **Validation:** Review the output.
   - Ensure every key shows `[OK]` and the masked value matches the expected suffix. Each Ardoq environment is listed under its own names: `ARDOQ_API_TOKEN_<priority>` and `ARDOQ_BASE_URL_<priority>`, or the unnumbered pair when that is how it is configured.
   - If any show `[FAIL] ... NOT FOUND`, verify a named value with exactly that **Name** exists in the APIM service.
4. **Authentication errors** stop the run and are audit-logged as `secrets.access.denied`:
   - `Could not authenticate to Azure`: no usable identity. On Databricks, check that `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET` are set from Databricks secrets.
   - `APIM access denied`: the identity lacks `Microsoft.ApiManagement/service/namedValues/listValue/action`. Assign the custom role described in the configuration guide; the built-in API Management Service Reader Role is not enough.
   - `Key Vault access denied`: a named value is a Key Vault reference and the identity may not get secrets from that vault. Assign **Key Vault Secrets User** on the vault.
5. **Other lookup failures** stop the run too. `APIM lookup failed` means API
   Management throttled the request, returned a server error or timed out. A
   value it could not return is never replaced by its default, so the run does
   not continue with the wrong schedule owner, Ardoq environments or
   registries. Run the command again once API Management answers.
6. **URL errors** name the key: `Invalid <KEY>: Scheme must be https.` or
   `Internal host names are not allowed.` Give the service's HTTPS endpoint
   under a public DNS name (configuration guide, "URL values").

---

## Runbook 2: Archiving or Purging a Legacy Workspace
Use this runbook to archive a legacy Ardoq workspace before retaining, purging, or deleting it. The wizard does not convert data to a particular target metamodel.

**When to use:**
- Transitioning from the legacy ServiceNow custom-table integration.
- Preparing a workspace for a separately configured target schema.
- Clearing every component from a workspace while keeping the workspace.

**Steps:**
1. Execute the Migration Wizard:
   ```bash
   python -m ardoq_sync.main --migrate
   ```
2. **Select workspaces.** The wizard lists every workspace with its ID, then
   asks for the IDs to **purge** (remove the data, keep the workspace;
   recommended) and the IDs to **delete** (remove the workspace), each as a
   comma-separated list. Press Enter to skip either. Workspaces you leave out
   are kept.
3. **Confirm.** For each list the wizard asks you to type the action word
   (`purge` or `delete`). Anything else cancels it.
4. **Legacy snapshot.** In every configured Ardoq environment, the workspace is
   archived to `$DBFS_BASE_PATH/archives/<priority>/<id>_<stamp>.json` with its
   HTML ledger beside it as `.html`, before anything is removed there. The files
   are read-only and kept; nothing cleans them up. PROD (priority 4, the
   highest) goes first and alone: if its archive or change fails, no other
   environment is touched.
   The lower environments then run concurrently, three attempts each, and an
   environment without the workspace is skipped. If one fails, the run names it;
   rerun the same purge or delete to finish it. A rerun purge purges PROD again,
   which is harmless; a rerun delete skips PROD, which no longer holds the
   workspace, because its PROD archive is on record.
5. **Deletion records.** Each deleted component is audited as
   `ardoq.component.deleted` with `reason=purge`, `trigger=operator`, and a
   deleted workspace as `ardoq.workspace.deleted`. Search Cribl for these
   events to see what was removed and where.
6. **Validation.** Sync state and the stored catalogs are reset, so the next
   sync pushes every item again with the configured `TYPE_REGISTRY` and the
   target workspace's metamodel. Deletions already queued, stale markers and
   orphan marks are kept, so nothing that was leaving Ardoq is forgotten.

**Through the API** ([ADR 0011](adr/0011-complete-the-api-operations.md)): with
`workspaces.admin`, `POST /api/v1/workspaces/{id}/purges` or `.../deletions`
with `{"confirm": "<id>", "reason": "..."}`. The workspace must be in
`ARDOQ_API_PURGEABLE_WORKSPACE_IDS`. `POST .../archives` (`sync.operate`) only
archives and renders the ledger, in every environment; the workspace must be in
`ARDOQ_API_WORKSPACE_IDS` or the purgeable list.

---

## Runbook 3: Backup and Restore
Use this runbook to manage point-in-time snapshots of your Ardoq workspaces.

**When to use:**
- Before making significant metamodel changes.
- To recover from an accidental deletion or corrupted sync.

**To Backup All Workspaces:**
```bash
python -m ardoq_sync.main --backup
```
Every configured environment that holds the workspace is backed up. PROD's
backups stay in `$DBFS_BASE_PATH/backups/`; each lower environment's go to
`$DBFS_BASE_PATH/backups/env-<priority>/`. The command exits 1 when any
workspace of any environment was not backed up, so a scheduler sees a partial
backup as a failure; the log names each one. A backup taken in the same second
as the last one is stamped one second later, so a delta never shares a stamp
with its full backup.

**To Restore a Specific Workspace:**
1. Identify the `Workspace ID` in Ardoq.
2. Run the restore command (replaces existing data with the latest backup):
   ```bash
   python -m ardoq_sync.main --restore <workspace_id> latest
   ```
3. To restore to a specific point in time, use the backup stamp format
   `YYYYMMDDThhmmssZ` (UTC) exactly as it appears in the backup filename --
   any other format is rejected and the restore aborts:
   ```bash
   python -m ardoq_sync.main --restore <workspace_id> 20260428T120000Z
   ```
   List the available stamps with:
   ```bash
   ls "$DBFS_BASE_PATH/backups/" | grep "^<workspace_id>_backup_"
   ```
   A workspace ID with upper-case letters, other characters or more than 96
   characters is filed under a key that ends in 16 hex digits; print it with:
   ```bash
   python -c "from ardoq_sync.store.databricks import DatabricksStore; print(DatabricksStore.workspace_key('<workspace_id>'))"
   ```
4. To restore a lower environment, add its priority (3 UAT, 2 QA, 1 DEV). The
   stamps come from that environment's directory (`backups/env-<priority>/`); a
   priority that is not configured fails the run with exit code 1:
   ```bash
   python -m ardoq_sync.main --restore <workspace_id> latest --environment 2
   ```
   Deletes the restore makes are audited with `reason=restore`,
   `trigger=operator`.

**What a restore changes.** The difference between the backup and the live
workspace is sent to Ardoq as one request, applied as a whole or not at all,
while it is at most 5,000 operations:

- components and references the workspace still holds are updated in place, by
  ID, with every backed-up field (name, description, parent, custom fields);
- those it has lost are created again, and what was added since is deleted;
- nothing is matched by name, so components that share a name stay apart;
- a component whose type changed after the backup keeps its current type,
  because Ardoq cannot change a type in an update; the run logs how many.

A restore that fails leaves the workspace as it was; the `restore.failure`
audit event carries the reason, and the command exits 1.

**A larger restore** goes in bounded resumable phases of at most 5,000
operations, each sent with `atomic=True` and audited as `restore.phase`:
reference deletes, then updates, then component creates (subtrees that fit in
5,000 operations include their references in one batch; larger subtrees are
split topologically parents-before-children, with real Ardoq `_id` values
resolved after each slice via `GET /api/v2/components` rather than relying on
an undocumented batch response body, followed by bounded reference-create
slices), then component deletes, the deepest first. A failed phase stops the
restore with the earlier phases applied and exits 1; run the same restore again
and it computes what still differs and carries on. Once every phase is sent,
the workspace is compared with the backup by each component's name path and
type and each reference's ends; any difference left fails the restore. The
comparison allows for what a restore cannot do: a component whose type changed
after the backup keeps its current type, since Ardoq does not change a type in
an update, and a backed-up component without a name is never sent. From its
first phase until a restore of the workspace succeeds, the primary
environment's workspace is marked in the sync state (`restores_in_progress`),
and the sync leaves the sources of that workspace out of its runs, audited as
`run.restore_pending`, so it never pushes into a workspace that is partly the
backup. Run the restore again to finish it; a state reset also clears the mark.
A restore of the primary (highest-priority) environment resets the sync state
of the sources configured to push to the restored workspace, so only they push
everything again on the next run; the sources of every other workspace keep
their state. A workspace no configured source pushes to resets every source
("Sync state reset: the next run pushes every source again"). Restoring a lower
environment leaves the sync state untouched so production catalogues are not
wiped.

A backup and an archive hold no credential-named value: each is redacted as it
is taken. A restore gives a redacted field the value the live record holds
now, and leaves it out of a record it has to create again, so a field that
held a credential is empty on a re-created record until its source is synced.

**If a run stops with "Sync state file ... reset it to start over".** The state
file (`$DBFS_BASE_PATH/sync_state.json`) is not valid JSON or not a JSON object.
The run refuses to start from empty state, which would forget stale markers and
queued deletions, audits `state.corrupt`, and keeps a copy beside the file as
`sync_state.json.corrupt`. Either:

1. repair the copy, if the damage is small (a truncated write), check it with
   `python -m json.tool sync_state.json.corrupt`, and move it back over
   `sync_state.json`; or
2. start over. Nothing can be read back from a damaged file, so its stale
   markers and queued deletions are lost; the catalogues are emptied and the next
   run is a full sync. Prefer the repair when the copy is recoverable:
   ```bash
   python -c "from ardoq_sync.store.databricks import DatabricksStore; DatabricksStore('$DBFS_BASE_PATH', '$DBFS_BASE_PATH/sync_state.json').reset_state()"
   ```
   `state.reset` is audited.

**Through the API** ([ADR 0011](adr/0011-complete-the-api-operations.md)):
- Back up one workspace with `POST /api/v1/workspaces/{id}/backups` and
  `{"kind": "auto"}` (a delta unless the full backup is due) or
  `{"kind": "full"}`. It needs `sync.operate`, and the workspace must be in
  `ARDOQ_API_WORKSPACE_IDS` or the purgeable list.
- Restore with `POST /api/v1/workspaces/{id}/restores` and
  `{"confirm": "<id>", "target": "latest", "reason": "..."}`, plus
  `"environment": <priority>` to restore a lower environment. It needs
  `workspaces.admin`, and the workspace must be in
  `ARDOQ_API_PURGEABLE_WORKSPACE_IDS`.
- Both return a job to poll. The job fails with `databricks-run-failed` when the
  backup or restore failed; the run's `backup.failure` or `restore.failure`
  audit event says why.

---

## Runbook 4: IriusRisk Threat Library Migration
Use this runbook to decommission IriusRisk and move your security threat intelligence into Ardoq.

**Steps:**
1. Archive the final state of IriusRisk for audit (written to
   `$DBFS_BASE_PATH/archives/iriusrisk/`):
   ```bash
   python -m ardoq_sync.main --archive-iriusrisk
   ```
2. Ingest the Threat Libraries into the Ardoq Security Knowledge Base:
   ```bash
   python -m ardoq_sync.main --migrate-iriusrisk
   ```
3. **Verification:** Check the 'Security Knowledge Base' workspace in Ardoq to ensure all Threats and Countermeasures are present.
   They are published under the source `IriusRiskLibrary`, so the IriusRisk
   threat-model sync, which may share the workspace, never removes them as its
   orphans. Map their types with `IriusRiskLibrary_Threat_0`,
   `IriusRiskLibrary_Countermeasure_0` and `IriusRiskLibrary_Weakness_0` in
   `TYPE_REGISTRY`; the earlier `IriusRisk_` keys still work, with a warning.
   Records of different libraries that share a name are told apart by a short
   digest added to the name.
4. **Optional: threat-engine links.** To link each cloud resource the threat
   engine matches to its knowledge-base threat, set the numeric
   `THREAT_ENGINE_REFERENCE_TYPE` named value to a reference type that only these
   links use, keep the IriusRisk connector enabled, and turn on
   `feature.threat_engine_links.enabled`. If a threat in `THREAT_REGISTRY` is not
   in the libraries, the run logs it and keeps that workspace's stale links.
   Links are reconciled only for the cloud sources whose tree the run pushed: a
   resource that no longer matches loses its link, and a `--sources` run leaves
   the other sources' links alone.

**Through the API:** step 2 is `POST /api/v1/iriusrisk-library-migrations`
with `workspaces.admin` ([ADR 0011](adr/0011-complete-the-api-operations.md)).

---

## Runbook 5: Troubleshooting Environment Drift
Use this runbook if you receive a "DRIFT ALERT" in the logs: a secondary Ardoq
environment has fallen behind PROD. For drift between the declared architecture
and the cloud, see Runbook 14.

**When to use:**
- When a secondary environment (UAT, QA, Dev) fails to sync after 3 retries.

**Steps:**
1. Check the logs to identify which environment failed (e.g., `UAT sync definitively failed`).
   Drift alerts are logged by `ardoq_sync.sync.multi_client.ArdoqMultiClient`, so a
   Cribl route or a log search on that logger finds them.
2. Verify the `ARDOQ_BASE_URL_N` and `ARDOQ_API_TOKEN_N` for that environment in APIM.
3. Manually trigger a sync to clear the drift:
   ```bash
   python -m ardoq_sync.main
   ```
4. If drift persists, check the Ardoq **Audit Log** for that environment to see if any manual metamodel changes are blocking the sync.

The run that reaches a drifted environment again sends it every flat catalogue
whole and deletes there the components a flat source no longer has, since the
environment missed those deletes too. When more than a fifth of a source's
components there would go at once, none are deleted and the run logs it:
compare the environment with PROD before accepting that many removals.

---

## Runbook 6: Registry Schema Validation
Use this runbook to troubleshoot component-type or attribute mapping issues.

**Steps:**
1. If resources are mapped to the wrong type or field, check the `RegistryValidator` logs.
2. The system automatically validates registries on load. If a registry is malformed, look for the `RegistryValidationError` in your Databricks logs.
3. Common fix: Ensure every registry in APIM is a valid JSON object (no trailing commas, not a list or a string) and its keys follow the `Source_ResourceType_Depth` naming convention.
4. A `TYPE_REGISTRY` key must equal what the connector emits, case and depth
   included: `Azure_microsoft.compute/virtualmachines_2`, not
   `Azure_VirtualMachine_0`. A key no node produces maps nothing and raises no
   error; the node takes `ARDOQ_COMPONENT_TYPE_ID`. To see the keys a source
   emits, read `resource_type` and `depth` in its
   `$DBFS_BASE_PATH/<source>_tree_raw.json`.
5. An architecture element is also tried under its C4 level, after its own type
   and before its depth: `ArchitectureAsCode_Container_1`, then
   `ArchitectureAsCode_Container`. Add those keys to give each C4 level its own
   component type; existing keys keep their meaning.

---

## Runbook 7: Validate and Sync an Architecture Manifest

Use this runbook when changing the Git-authored Architecture-as-Code manifest or
repository, in JSON or YAML.

1. Validate the manifest locally or in CI without Ardoq credentials:
   ```bash
   python -m ardoq_sync.connectors.architecture_as_code path/to/manifest.json
   python -m ardoq_sync.connectors.architecture_as_code path/to/manifest.yaml
   ```
   YAML is read as JSON would be: an anchor, alias, tag or duplicate key fails,
   naming the line, and `yes`, `on` or a bare date stay strings. Every object's
   keys are closed, so a misspelt key fails naming the file, the element and the
   keys allowed; Ardoq attributes belong in `fields`. After upgrading, a JSON
   file that carried extra keys fails until they are moved into `fields` or
   removed.
2. Confirm the sync runtime can read the same file at the path stored in APIM as
   `ARCHITECTURE_AS_CODE_MANIFEST_PATH`.
3. Confirm the target workspace has the component and reference types used by the
   manifest, and configure component types in `TYPE_REGISTRY`.
4. Enable LaunchDarkly flag `connector.architecture_as_code.enabled` in the
   intended environment, then run the standard sync. Use a non-production
   workspace first.
5. Check the run logs and workspace for the expected components, containment, and
   typed relationships. The offline validator cannot verify that a reference
   type ID exists in the tenant; use the live contract test for that check.

The CI validation step never publishes pull-request content to Ardoq. Git merge
promotion is not currently implemented by this repository.

For schema version 2 manifests, the validator also enforces the risk mitigation
policy. If CI fails with "relies on an exception that expired", either add a
`controlRefs` entry for the risk or have the risk owner renew the exception with
a new `expires` date and `approvedBy`. Pull requests that change a manifest must
cite an affected risk ID, or include a line starting `No risk impact:` with the
reason.

**Runtime links.** To link each runtime-bound deployment or infrastructure node
to the cloud or VMware component it is:

1. Create a reference type in the architecture workspace used for nothing else,
   and set its numeric ID as `ARCHITECTURE_RUNTIME_REFERENCE_TYPE` (bootstrap key
   `ardoq.referenceTypes.architectureRuntimeLink`; `--verify-connectivity`
   checks it exists).
2. Turn on `feature.architecture_runtime_links.enabled` in a non-production
   environment first, with the providers' connectors enabled.
3. After a sync, check `cross_workspace_links.reconciled` for each provider
   workspace. A binding whose resource the provider's tree lacks is listed as
   unresolved and stops stale runtime links being deleted there; fix the
   binding's `resourceId` or the provider's read. A provider left out of a run
   keeps its links.

---

## Runbook 8: Enable Threat-Intelligence Enrichment

Use this runbook to turn on Google Threat Intelligence (GTI), Microsoft Sentinel,
or both. Enable one provider at a time, in DEV first.

**Prerequisites:**
- Components in the manifest declare `technologies` (preferably with `cpe`) or
  `knownVulnerabilities`; without them nothing is looked up.
- `TYPE_REGISTRY` has the `ThreatIntel_*` entries listed in the configuration
  guide, and the three `THREAT_INTEL_REFERENCE_TYPE_*` values name reference
  types that exist in the workspace.

**GTI:**
1. Confirm the GTI licence. Threat actors, campaigns and threat profiles need
   Enterprise or Enterprise Plus; vulnerability lookups work on lower tiers.
2. Store `GTI_API_KEY` in APIM. Optionally store `GTI_THREAT_PROFILE_ID`, and
   set `GTI_REQUEST_BUDGET` so that the budget times the number of daily runs
   stays inside the licence quota.
3. Enable `feature.threat_intel_gti.enabled` and run a sync, or run only the
   enrichment (below).

**Sentinel:**
1. Confirm the TAXII feeds of interest are connected in Sentinel and that
   `ThreatIntelObjects` has rows:
   ```kusto
   ThreatIntelObjects | summarize count() by StixType
   ```
2. Grant the sync's Azure identity Log Analytics Reader on the Sentinel
   workspace.
3. Store `SENTINEL_LOG_ANALYTICS_WORKSPACE_ID` (the workspace GUID) in APIM, and
   optionally `SENTINEL_LOOKBACK_DAYS`.
4. Enable `feature.threat_intel_sentinel.enabled` and run a sync.

**Enrichment only:** `ardoq-sync --operation intel_enrich --providers gti` (or
`POST /api/v1/intel-enrichments` with `{"providers": ["gti"]}` and
`sync.operate`) re-pushes the model trees with fresh intelligence and records
evidence, without syncing any catalog. Omit `--providers` to use every enabled
provider; one that is not enabled and configured stops the run. It emits
`intel_enrichment.start` and `intel_enrichment.complete`.

**Verify:**
1. Look for these log lines from the run:
   ```text
   ardoq_sync.sync.manager.SyncManager - INFO - Threat-intel enrichment enabled: GTI, Sentinel.
   ardoq_sync.intel.enricher.ThreatIntelEnricher - INFO - Threat intelligence: <n> object(s), <n> exposure(s), <n> error(s).
   ```
   and the audit events `threat_intel.enrich.complete` and
   `threat_intel.evidence.written`.
2. In Ardoq, open the "Threat Intelligence" branch of the architecture
   workspace and confirm vulnerabilities reference the components they affect.
3. Any `threat_intel.provider.error` audit event means intel is partial for that
   run; the message says whether a lookup failed or the budget ran out.

**Disable:** turn the flag off. Existing intel components stay in Ardoq until
removed; later runs add no new intel.

---

## Runbook 9: Verify Threat-Intelligence Evidence

Evidence files live under `<DBFS_BASE_PATH>/evidence/threat_intel/`, one per run,
named `<UTC timestamp>_<digest prefix>.json` and read-only.

1. Verify a file's digest and signature in a trusted environment. Load
   `HMAC_SALT_KEY` into the `EVIDENCE_KEY` environment variable from your secret
   store; don't type it on the command line, where shell history keeps it.
   ```bash
   python -m ardoq_sync.intel.exposure_check path/to/manifest.json \
     --snapshot path/to/evidence.json --signing-key-env EVIDENCE_KEY
   ```
   An invalid digest or signature exits with status 2 and an explanation.

   Through the API, with `intel.read`: `GET /api/v1/evidence` lists published
   envelopes, `GET /api/v1/evidence/{id}/content` returns one exactly as stored,
   and `POST /api/v1/evidence/{id}/verifications` checks its digest. The API
   never checks signatures (`signature_valid` is `null`): run step 1 on the
   downloaded envelope for that ([ADR 0011](adr/0011-complete-the-api-operations.md)).
2. To feed pull-request checks, copy the latest evidence file to a path the CI
   runner can read and set the repository variable `INTEL_SNAPSHOT_PATH` to it.
   Pull-request jobs verify the digest only; they are never given the key.
3. For retention, apply an immutability (WORM) policy to the storage behind the
   evidence directory. Write-once file creation prevents accidental overwrites
   but not deliberate deletion by an administrator.

---

## Runbook 10: Forward Logs to Cribl Stream

1. In Cribl Stream, add an HTTP/S (Bulk API) Source with TLS enabled and an auth
   token. Note its host and port (default 10080).
2. Store `CRIBL_INGEST_URL` (for example `https://cribl.example.com:10080`) and
   `CRIBL_AUTH_TOKEN` in APIM. Optionally set `CRIBL_LOG_LEVEL`.
3. Run any command, for example `ardoq-sync --verify-secrets`. The log shows:
   ```text
   ardoq_sync.utils.cribl - INFO - Forwarding logs to Cribl at cribl.example.com.
   ```
4. In Cribl, confirm events arrive with `source=ardoq-sync`. Audit events have
   `sourcetype=ardoq-sync:audit` and their fields under `audit`, for example
   `audit.event=migration.purge.start`.

**Troubleshooting:** forwarding problems are logged locally by
`ardoq_sync.utils.cribl.CriblLogHandler` and never forwarded. "Cribl rejected a
batch ... status 401" means the token is wrong; "Cribl is throttling" means the
source returned 429 or 503 and the batch is being retried. At shutdown the handler
logs how many events it dropped, if any.

`ardoq-sync-api` does not read these named values; the API is never given API
Management. To forward its logs:

1. Create a Kubernetes Secret in the API namespace (`namespace`, default
   `ardoq-sync`) with a `CRIBL_AUTH_TOKEN` key holding the API's Cribl token:
   ```bash
   kubectl -n ardoq-sync create secret generic ardoq-sync-api-cribl \
     --from-literal=CRIBL_AUTH_TOKEN=<token>
   ```
2. Set `forward_api_logs = true` and `canonical_cribl_ingest_url` in
   `terraform.tfvars`, and `api_cribl_token_secret` if the Secret has another
   name; optionally set `api_cribl_log_level`. Apply.
3. Without `CRIBL_INGEST_URL` the API logs "CRIBL_INGEST_URL is not set; API logs
   are not forwarded to Cribl" at start-up and keeps its logs local.

To stop forwarding, remove `CRIBL_INGEST_URL` or `CRIBL_AUTH_TOKEN` from APIM.

---

## Runbook 11: Run the Control-Plane API

1. Register an application in Microsoft Entra ID for the API. Expose the scopes
   `sync.read`, `sync.operate`, `workspaces.admin` and `intel.read`
   (delegated), and define the same names as app roles for service callers.
   Entra ID accepts a scope and a role of one name only when both carry the
   same ID. Set the application to issue v2.0 access tokens
   (`requestedAccessTokenVersion` 2): their audience is the application (client)
   ID, which is the value of `ARDOQ_API_JWT_AUDIENCE`, and a caller still asks
   for the scope by the Application ID URI, as in `api://<application ID>/sync.read`.
2. Install with `pip install -e '.[api]'`. Provide the settings from the
   [API guide](api/README.md#configuration) through the hosting platform's
   secret store; `ARDOQ_API_CURSOR_SECRET` must be at least 32 random bytes.
3. With more than one replica, set `ARDOQ_API_REDIS_URL` to a `rediss://`
   endpoint shared by all replicas. With password authentication the URL
   carries the password (`rediss://:<password>@host:port`), and it takes no
   query string in either mode: both are refused at start-up. Without it, the start-up log shows:
   ```text
   ardoq_sync.api.app - WARNING - Using the in-memory idempotency store; it is only correct with a single replica.
   ```
4. For production, provision the job and the API with Terraform (Runbook 15):
   it runs the API on AKS and sets every production setting. Without
   `ARDOQ_API_DATABRICKS_HOST` the API refuses to start, unless
   `ARDOQ_API_DEV_SEEDED=true` asks for development mode, with stand-in
   handlers and seeded data; it then logs:
   ```text
   ardoq_sync.api.app - WARNING - Development mode: jobs use stand-in handlers and reads use seeded data. Set ARDOQ_API_DATABRICKS_HOST and the production settings for real runs.
   ```
5. Start it with `ardoq-sync-api`. It takes no arguments (`--help` says so
   without reading a setting); a setting that is missing or refused is logged in
   one error line and the command exits 2. Without the `api` extra installed it
   names the extra and exits 1. Set `ARDOQ_API_HOST=0.0.0.0` only inside a
   container (the image does), and `ARDOQ_API_TRUSTED_PROXIES` to the addresses
   or networks of the proxy in front of it: on AKS, the ingress controller's
   pod network.
6. In APIM, route `/ardoq-sync/api/*` to the backend, validate Entra ID
   tokens for the same audience, and rate-limit by the token's subject. Publish
   `GET /healthz` and `GET /readyz` as operations of their own that need no
   token and are limited per client address, so monitors and the acceptance
   check can call them through the gateway. On AKS, Terraform does this
   (Runbook 15) with `validate-azure-ad-token`, `rate-limit-by-key` and a
   `choose` on the operation ID. Point the backend health probe at `/healthz` (liveness) and route
   traffic only to replicas whose `/readyz` returns `200`. `/readyz` returns a
   `503` problem naming the failing check when the job worker is stopped or the
   idempotency store does not answer within two seconds.
7. Verify: `GET /healthz` returns `{"status": "ok"}`; `GET /readyz` returns
   `{"status": "ready", ...}`; `GET /api/v1/sources` without a token returns
   `401` with `application/problem+json`.

**Troubleshooting:** every error carries `request_id`; search the logs for it.
`401` with `invalid_token` means the issuer, audience or signing key did not
match. `403 insufficient-scope` means the token lacks the operation's scope in
`scp` (a space-separated string) or `roles` (a list of strings); a claim in any
other shape grants nothing.
Repeated `409 idempotency-request-in-progress` means the client is retrying
faster than the original request completes; it should honour `Retry-After`.
`409 engine-busy` means an engine operation of another kind is active, or the
sync job has a run; poll `links.running_job` and retry when it ends.
`400 cursor-mismatch` means the cursor was issued for another collection,
filter or sort, or before an upgrade; restart the listing without it.
Denials are audited as `gateway.auth.denied` and `api.authorization.denied`.

---

## Runbook 12: Publish Catalogs to Unity Catalog

Do this once per environment. Afterwards, access is managed by group
membership, with no per-person grants ([ADR 0008](adr/0008-unity-catalog-read-surface.md)).

1. **Create the objects.** As a catalog owner, create the schema and a volume
   for the sync's storage, and point `DBFS_BASE_PATH` inside it:
   ```sql
   CREATE SCHEMA IF NOT EXISTS arch.inventory;
   CREATE VOLUME IF NOT EXISTS arch.inventory.sync;
   ```
   Then set `DBFS_BASE_PATH` to `/Volumes/arch/inventory/sync/ardoq-sync`.
2. **Grant the sync identity** (here the service principal `ardoq-sync-sp`):
   ```sql
   GRANT USE CATALOG ON CATALOG arch TO `ardoq-sync-sp`;
   GRANT USE SCHEMA, CREATE TABLE, MODIFY, SELECT ON SCHEMA arch.inventory TO `ardoq-sync-sp`;
   GRANT READ VOLUME, WRITE VOLUME ON VOLUME arch.inventory.sync TO `ardoq-sync-sp`;
   ```
   Also give it `CAN USE` on the SQL warehouse. In a deployment that masks its
   views (Runbook 34) it needs `CREATE FUNCTION` on the schema as well.
3. **Configure the sync.** Store `DATABRICKS_HOST`, `DATABRICKS_SQL_WAREHOUSE_ID`,
   `UNITY_CATALOG_CATALOG` and `UNITY_CATALOG_SCHEMA` in APIM, then turn on
   `feature.unity_catalog_publish.enabled`.
4. **Run and check.** Run `ardoq-sync`. The log shows:
   ```text
   ardoq_sync.sync.unity_catalog.UnityCatalogPublisher - INFO - Published 6 source(s) to arch.inventory: 18432 items, 112 stale.
   ```
   The first run creates `catalog_items`, `sync_runs` and the three `v_` views.
   In continuous mode, the views refresh after every 00, 06, 12 and 18 UTC slot.
   Check freshness with `SELECT source_id, last_published_at, ardoq_pending
   FROM arch.inventory.v_sources`. A non-zero `ardoq_pending` means that
   source's Ardoq push failed and is retried at the next slot.
5. **Grant consumers the views only.** Use an Entra ID group synced to the
   Databricks account; the base tables hold raw payloads and stay private:
   ```sql
   GRANT USE CATALOG ON CATALOG arch TO `architecture-data-readers`;
   GRANT USE SCHEMA ON SCHEMA arch.inventory TO `architecture-data-readers`;
   GRANT SELECT ON VIEW arch.inventory.v_catalog_items TO `architecture-data-readers`;
   GRANT SELECT ON VIEW arch.inventory.v_sources TO `architecture-data-readers`;
   GRANT SELECT ON VIEW arch.inventory.v_sync_runs TO `architecture-data-readers`;
   ```
   The read-model views (`v_backups`, `v_evidence`, `v_sync_run_results`,
   `v_environments`) serve the API ([ADR 0011](adr/0011-complete-the-api-operations.md));
   Terraform grants them to its identity. Grant `v_evidence` to people only if
   they may read threat-intelligence content.
   With the architecture scorecards on (ADR 0050), grant their two views once
   the first run has published scorecards and so created them; no identity is
   granted them by Terraform:
   ```sql
   GRANT SELECT ON VIEW arch.inventory.v_architecture_scorecards TO `architecture-data-readers`;
   GRANT SELECT ON VIEW arch.inventory.v_architecture_scorecard_findings TO `architecture-data-readers`;
   ```
   Also grant the group `CAN USE` on a SQL warehouse for querying, separate from
   the sync's.
6. **Hand membership to an owner.** Manage the group through an Entra ID access
   package with a named approver, and set the schema's access request
   destination to that approver. New readers then ask the approver, not you.
7. **Share outside the workspace** only through Delta Sharing of the views.

**Troubleshooting:**
- `unity_catalog.publish.failure` with `stage=setup` means the sync identity
  lacks a schema privilege or `CAN USE` on the warehouse.
- `stage=load` names the failing source, which keeps its previous rows.
- `stage=run_record` means the source's items were loaded but its `sync_runs`
  row could not be written: the catalogue is current and the run is missing
  from `sync_runs` for that source. The next run writes its own row; a publish
  repeated for the same run replaces the row and never adds a second one.
- "must be a Unity Catalog volume" means `DBFS_BASE_PATH` is not under
  `/Volumes/`.
- Readers who get `PERMISSION_DENIED` on a view are missing `USE CATALOG` or
  `USE SCHEMA`, not `SELECT` on the tables.

---

## Runbook 13: Architecture Policy Gates

**When to use:** a pull request fails `Architecture policy gates`, `Pull-request
risk links` or `C4 diagrams match the model`, or Cribl shows `policy.violation`.

**Steps:**
1. Reproduce locally; each line names the rule and the file that declares the
   element:
   ```bash
   python -m ardoq_sync.architecture.policy_engine \
     --patterns <pattern-library> <repository-or-manifest>
   ```
2. Fix the model where the rule is right: add the deployment mapping, NFR,
   interface `specPath` or authentication, or move off a deprecated technology.
3. Where the rule is right but the fix must wait, add a time-boxed exception to
   `06-security/` with a reason, an expiry and an approver, and get it reviewed:
   ```json
   {"policyExceptions": [{"rule": "nfr-resiliency", "elementId": "legacy-billing",
     "reason": "Zone-redundant SKU migration in Q1.", "expires": "2027-03-31",
     "approvedBy": "architecture-review-board"}]}
   ```
   An expired exception fails the gate again; renew it deliberately or fix the model.
   For `pattern-conformance` failures, and `nfr-resiliency` messages ending
   "only an unexpired exception naming ...", follow
   [Runbook 16](#runbook-16-authoring-reference-architecture-patterns-and-investigating-resiliency-drift),
   part B.
4. To change a rule for everyone, edit its policy in `policies/` (severity,
   parameters or `enabled`) in its own reviewed pull request.
5. For `Pull-request risk links`, cite a declared risk ID in the description or
   add a `No risk impact:` line with a reason.
6. For stale diagrams, regenerate and commit them:
   ```bash
   python -m ardoq_sync.architecture.diagrams <repository> \
     --out <repository>/11-diagrams --name "<workspace name>"
   ```
7. For `Changed paths`, the gate was given a changed path outside the working
   directory. Run it from the root of the checkout, on the output of
   `git -c core.quotePath=false diff --name-only --no-renames origin/main...HEAD`,
   as CI does; without `--no-renames` a moved file is listed only under its new
   path and the gate misses the old one. `--repository must be inside the working directory`
   means the same for a repository root.
8. For `patternsDir ... passes through a symlink` or `resolves outside the
   repository`, the policy names a library that is not a real directory inside
   its own repository. Move the library into the repository, or pass it with
   `--patterns` (the gate and the engine) or `REFERENCE_PATTERNS_PATH` (the
   sync).

**At sync time** the same rules run without blocking ingestion. Each error is
audited as `policy.violation`, and the report is written as signed evidence
under `evidence/architecture_policy/`. `policy=policy-config` means a file in
`policies/` is invalid, or the pattern library at `REFERENCE_PATTERNS_PATH`
cannot be read, and no rule results were recorded for that run. Each solution
that declares `implementsPattern` is audited as
`policy.pattern_conformance.evaluated` with its `status`.

---

## Runbook 14: Architecture Drift Detection

**When to use:** after a sync, to compare the declared deployment layer with the
cloud resources the sync discovered.

**Prerequisites:** deployment and infrastructure nodes carry `runtime` bindings
(see `docs/architecture_as_code.md`), and the cloud connectors have run, so
`aws_tree_raw.json`, `azure_tree_raw.json`, `gcp_tree_raw.json`,
`oci_tree_raw.json` or `vmware_tree_raw.json` exist under `DBFS_BASE_PATH`. A
VMware binding names the vCenter identifier (`vm-101`, `host-10`, `domain-c8`).

**Steps:**
1. Run it in the sync runtime:
   ```bash
   ardoq-sync --drift --fail-on-drift
   ```
   Exit `0` means no drift or no `--fail-on-drift`; `3` means phantom, shadow or
   configuration drift, or a high resiliency finding; `1` means the run failed,
   including an unreadable pattern library at `REFERENCE_PATTERNS_PATH`. The full report is written as signed evidence under
   `evidence/architecture_drift/`, and the counts are audited as `drift.report`.
2. Triage the report:
   - **phantom**: declared but not discovered. Either the resource was removed
     or renamed, or the binding's `resourceId` is wrong.
   - **shadow**: discovered but unclaimed. Model it and bind it, or confirm it
     is out of scope. Only the first 500 are listed; `summary.shadow` counts all.
   - **configuration**: the bound resource's type or a reported property
     differs from the declaration.
   - **resiliencyDrift**: the resource is single-zone, unencrypted or keeps
     backups for fewer days than the node's `nfr` or a hosted pattern role
     requires; `evidenceField` names the provider field read. Fix the resource,
     or correct the declaration in a reviewed pull request. `high` findings
     (critical elements or tier 1 pattern roles) fail `--fail-on-drift`.
   - **resiliencyNotObservable**: a declared capability no verified provider
     field shows. It is neither drift nor compliance; confirm it by other means.

     Runbook 16, part C, covers investigating both.
   - **notEvaluated**: no inventory for that provider; enable its connector.
     Each entry names the binding that was not compared.
   - **bindingsCompared**: every binding the comparison looked at, whatever it
     found. The sync holds it against the design it reads (ADR 0079): an element
     bound since says `Not compared` in the curated data until the next
     comparison, and a comparison made before this list was written is not
     staged at all.
3. Schedule it after each regional sync and alert in Cribl when
   `drift.report` phantom or shadow counts grow, or `resiliency_high` is above
   zero (EA-205).

Open ports are not compared: no connector collects network rules.

---

## Runbook 15: Provision the Sync Job and the API (Terraform)

**When to use:** to create or change an environment's Databricks sync job and
the control-plane API on AKS ([ADR 0009](adr/0009-run-api-operations-as-a-databricks-job.md),
[ADR 0010](adr/0010-provision-with-terraform-on-aks.md)). `infra/terraform/`
creates the job, the API's identity and access, Azure Managed Redis and the
API's AKS workload, and hands the schedule from `--continuous` to the job.

**Prerequisites:**
- Unity Catalog publishing works (Runbook 12): the grants need the consumer views.
- The sync's service principal exists in Entra ID and the Databricks workspace,
  has APIM access (Runbook 1) and the grants of Runbook 12, and its client
  secret is in a Databricks secret scope:
  ```bash
  databricks secrets create-scope ardoq-sync
  databricks secrets put-secret ardoq-sync sync-client-secret
  databricks secrets put-acl ardoq-sync <sync application ID> READ
  ```
  Without `READ` on the scope the job's cluster ends at once with
  `Spark secret resolution failed`. The principal also needs the workspace's
  unrestricted cluster creation entitlement, or a cluster policy that lets it
  start the job's cluster; without it the run fails with `You are not
  authorized to create clusters`.
- `node_type_id` names a VM size the workspace's region offers the
  subscription, within its core quota. A size the region cannot supply ends the
  run with `CLOUD_PROVIDER_RESOURCE_STOCKOUT`.
- The API Management instance is on a tier that has the `rate-limit-by-key`
  policy. The Consumption tier does not, and refuses the API's policy with a
  validation error.
- The API's Entra ID app registration exists with its scopes and app roles
  (Runbook 11, step 1); Terraform takes its application (client) ID as
  `api_jwt_audience`, the audience of its v2.0 tokens.
- The AKS cluster has the OIDC issuer and workload identity enabled, and an
  ingress controller that API Management reaches. The certificate for
  `api_hostname` is a TLS secret in the API's namespace.
- A `privatelink.redis.azure.net` private DNS zone is linked to the cluster's
  virtual network, and a subnet is free for the private endpoint.
- The person or pipeline applying Terraform can create the Azure resources,
  manage the APIM named value, administer the Databricks workspace, and write
  to the cluster. To name the sync service principal as the job's run-as
  identity they hold the **Service Principal: User** role on it; being a
  workspace admin or the principal's manager is not enough, and the job is
  refused with `must have 'servicePrincipal.user' role`.

**Steps:**
1. **Build and upload the wheel.** Upload it to a Unity Catalog volume the sync
   principal can read:
   ```bash
   python -m pip install build && python -m build --wheel
   databricks fs cp dist/ardoq_sync-1.0.0-py3-none-any.whl \
     dbfs:/Volumes/arch/inventory/sync/artifacts/
   ```
2. **Build and push the API image**, then note its digest:
   ```bash
   docker build -t acrplatformdev.azurecr.io/ardoq-sync-api:1.0.0 .
   docker push acrplatformdev.azurecr.io/ardoq-sync-api:1.0.0
   az acr repository show --name acrplatformdev --image ardoq-sync-api:1.0.0 \
     --query digest -o tsv
   ```
3. **Fill in the variables.** Copy `infra/terraform/terraform.tfvars.example` to
   `dev.tfvars` (git ignores it) and set `api_image` to
   `<registry>/ardoq-sync-api@<digest>`. Set `schedule_paused = true` if the job
   must not run on schedule yet.
4. **Plan.** Keep state in an access-restricted, encrypted storage container: it
   holds the cursor-signing key.
   ```bash
   cd infra/terraform
   az aks get-credentials -g rg-aks-dev -n aks-platform-dev
   kubelogin convert-kubeconfig -l azurecli
   terraform init -backend-config="resource_group_name=rg-tfstate" \
     -backend-config="storage_account_name=sttfstatedev" \
     -backend-config="container_name=tfstate" -backend-config="key=ardoq-sync-dev.tfstate" \
     -backend-config="use_azuread_auth=true"
   terraform plan -var-file=dev.tfvars -out=dev.plan
   ```
   Check the plan: the job has `max_concurrent_runs = 1` and queueing; the
   API's service principal gets only `CAN_MANAGE_RUN`, `CAN_USE` on its own
   warehouse, and the catalog, schema and view grants; the API Management API
   has `GET` and `POST` operations for `/api/*` and `GET` operations for
   `/healthz` and `/readyz`, and its policy validates the token for every
   operation but those two.
5. **Apply** with `terraform apply dev.plan`. Applying sets
   `SYNC_SCHEDULE_OWNER=databricks` in APIM: every `ardoq-sync --continuous`
   process stops before its next cycle and logs:
   ```text
   ardoq_sync.main - ERROR - SYNC_SCHEDULE_OWNER is 'databricks': the Databricks sync job runs the schedule under its lock (ADR 0010). Stopping --continuous.
   ```
   Each stopped process emits `scheduler.continuous.refused` in Cribl. Remove
   `--continuous` from those hosts' service managers so it does not restart.
   The API's pods also get an egress policy: DNS to the cluster's CoreDNS pods
   (`kube-system`, `k8s-app=kube-dns`) and to the addresses in
   `api_dns_resolver_cidrs` (the two AKS LocalDNS addresses by default; set it
   to the cluster's node-local resolver, or to an empty list), and the TCP ports in
   `api_egress_tcp_ports` (443 for Entra ID, Databricks and log shipping, and
   10000 for Azure Managed Redis by default). Apply it in a non-production
   cluster first and check the API's readiness and a sync request: a port the
   API is configured to call and the list lacks, such as a Cribl endpoint on
   another port, is refused until it is added.
6. **Run the job once** with its defaults (Run now). It backs up and then syncs:
   `run.start` and `run.complete` reach Cribl, `v_sync_runs` gains a row, and
   the read-model views (`v_backups`, `v_evidence`, `v_sync_run_results`,
   `v_environments`) are created. On a first apply, the grants on those views
   fail until this run has created them; apply again afterwards.
7. **Acceptance (EA-804).** Once the pods are ready, as a caller with
   `sync.operate`:
   ```bash
   az login
   ardoq-sync-acceptance --base-url "https://<gateway>/$(terraform output -raw api_gateway_path)" \
     --scope api://ardoq-sync/.default
   ```
   It checks health, readiness and token enforcement, starts a sync, confirms a
   concurrent sync gets `409 sync-already-running`, and waits for the job to
   complete as a Databricks run. It ends with:
   ```text
   ardoq_sync.api.acceptance - INFO - Acceptance passed: job job_... ran as Databricks run ... Compare the Ardoq result with the last scheduled run (Runbook 15, step 7).
   ```
   Then compare the run's Ardoq result with the last scheduled run's.

**Changing an environment:** edit the variables or the module in a pull
request; CI checks the format and validates it. Plan and apply as in steps 4
and 5. A new API image is a new `api_image` digest.

**Failure modes:**
- API start-up fails with "must set max_concurrent_runs to 1": someone changed
  the job outside Terraform; `terraform apply` restores it.
- No pod is created and the ReplicaSet reports `violates PodSecurity
  "restricted"`: the namespace enforces the restricted profile; a container
  that does not set `runAsNonRoot` itself is refused.
- The API exits at start-up with `Databricks Jobs request failed with status
  403`: its service principal lacks the workspace entitlement, which Terraform
  sets; someone removed it outside Terraform.
- Pods are not ready and log Redis authentication errors: the access policy
  assignment or the federated credential is still propagating, or the pod lacks
  the `azure.workload.identity/use` label.
- A grant fails with "does not exist": the views are not published yet
  (Runbook 12).
- APIM returns `401` for a valid token: the token's audience is not
  `api_jwt_audience`, or it was issued by another tenant.
- The acceptance check fails with `GET /healthz returned 401`: the gateway
  still has the policy that asked every request for a token; apply the current
  module.
- APIM returns `404` for a path outside `/api/`, `/healthz` and `/readyz`: the
  API publishes nothing else.
- A job fails with `engine-busy`: queueing was turned off outside Terraform.
- A job fails with `databricks-run-failed`: open the run in Databricks; its
  `run.failure` audit event carries the same `request_id` as the API job.
- `--operation purge` or `delete` exits 1 without deleting anything when the
  archive could not be written (`migration.purge.failure` or
  `migration.delete.failure`, "archive failed").
- A resync or enrichment job fails with `databricks-run-failed` and the run logs
  "Only native-delta sources can be resynced" or "providers not enabled or
  configured": the API and the engine disagree on the source or the provider
  flags; check LaunchDarkly.

---

## Runbook 16: Authoring Reference Architecture Patterns and Investigating Resiliency Drift

**When to use:** to add or change a reference pattern; when a pull request
fails `pattern-conformance`, or an `nfr-resiliency` check on a pattern-bound
element; or when `ardoq-sync --drift` reports `resiliencyDrift`. Background:
[Reference Architectures & Resiliency Patterns](architecture_as_code.md#reference-architectures--resiliency-patterns)
and [ADR 0012](adr/0012-reference-architecture-patterns.md).

**Prerequisites:** a checkout with the pattern library
(`examples/reference-architectures/` here) and the architecture repository; for
part C, the sync runtime with `REFERENCE_PATTERNS_PATH` set to the mounted
library and the cloud connectors enabled.

### A. Author or change a pattern

1. Copy an existing pattern folder, for example
   `examples/reference-architectures/resilient-web-api/`, to
   `<library>/<pattern-id>/pattern.json`. The folder may hold only
   `pattern.json` and a `README.md`.
2. Set `id`, `name`, `version`, `category`, `description` and `status`
   (`draft` while it is reviewed, then `approved`). Raise `version` on every
   change that can make a conforming solution fail. To specialise an existing
   pattern, set `extends` to its `id` and declare only what changes: a child may
   only tighten its parent, and the library refuses to load otherwise, naming the
   child's file and the loosened key.
3. Declare the building blocks (role, `allowedC4Levels`,
   `allowedTechnologies`, `cardinality`), the relationships between roles with
   the reference type the models use, and `minimumResiliency` with every key.
   Add a block `resiliencyProfile` only where one role needs more.
4. Use only technologies the `10-standards/` catalogue approves, or the
   solutions will fail `approved-technology` too.
5. Validate the library and every model that uses it:
   ```bash
   python -m ardoq_sync.architecture.policy_engine \
     --patterns examples/reference-architectures examples/architecture-repository
   ```
   A load error names the file and key. `[pattern] ... not in the reference
   pattern library` means the solution names an `id` the library does not hold.
6. Open a pull request with the architecture review board as reviewer. CI
   re-checks every source when a library file changes; list any solution the
   change breaks and how it will be fixed or waived.
7. After merge, make sure the sync runtime's mounted library
   (`REFERENCE_PATTERNS_PATH`) is updated before the next run.
8. To retire a pattern, set `status` to `retired` and give solutions a
   successor first: every solution still implementing it then fails the gate,
   and no pattern may extend it.

### B. Fix a failed conformance gate

1. Reproduce with the command in A.5. Each message starts with the check:

   | Check | Meaning | Fix |
   |---|---|---|
   | `[cardinality]` | A mandatory role is unbound, or a single role is bound twice. | Bind the role in `roleBindings`, or remove the extra element. |
   | `[c4Level]` | The bound element's level is not allowed for the role. | Bind the right element, or move it to the right folder. |
   | `[role]` | `roleBindings` names a role the pattern does not have. | Fix the role name. |
   | `[relationship]` | A required relationship between two roles is missing. | Add it to the source element (or one of its components) with the pattern's reference type. |
   | `[technology]` | A bound element uses a technology the role does not allow. | Change the technology, or the pattern in a reviewed change. |
   | `[resiliency]` | The node the element runs on falls short of the role's profile, including its tier ("tier is not stated" or "less strict"). | Raise the node's `nfr` or `tier` (after the infrastructure really meets it), or deploy the element elsewhere. A tier on a parent node is inherited. |
   | `[pattern]` | The pattern is not in the library, no library was found, or an `enforceOnTiers` system declares none. | Fix the `id`, pass `--patterns`, or declare `implementsPattern`. |
   | `[scope]` | A bound element is outside the solution's software system and is not a node it runs on. | Bind an element of the same system, or move the declaration to the system that owns both. |
   | `[status]` | The pattern is retired (error) or draft or deprecated (warning). | Move to the pattern's successor, or ask the board to approve it. |

2. An `nfr-resiliency` message ending "only an unexpired exception naming ..."
   concerns a pattern-bound element that is tier 1 or named by a
   critical-impact risk. Policy settings cannot relax it; fix the node, or add
   an exception with that element's `elementId`, a reason, an expiry and an
   approver.
3. Where the fix must wait, add a time-boxed exception in `06-security/` for
   `pattern-conformance` and the element (or the solution, for a missing role
   or relationship). The solution then reports `Exempt` in the policy evidence
   and in Ardoq until the exception expires and the gate fails again.

### C. Investigate resiliency drift

1. Run drift in the sync runtime:
   ```bash
   ardoq-sync --drift --fail-on-drift
   ```
   Exit `3` means at least one `high` finding (a node hosting a tier 1 element,
   an element named by a critical-impact risk, or a tier 1 pattern role), or
   phantom, shadow or configuration drift. Exit `1` with "Cannot run drift"
   means the pattern library could not be read: fix `REFERENCE_PATTERNS_PATH`.
2. Open the newest evidence under `evidence/architecture_drift/` and verify its
   digest and signature in a trusted environment, with `HMAC_SALT_KEY` loaded
   into `EVIDENCE_KEY` from your secret store (never typed on the command line):
   ```bash
   python -c 'import json, os, sys
   from ardoq_sync.store.evidence import verify_envelope
   verify_envelope(json.load(open(sys.argv[1])), signing_key=os.environ["EVIDENCE_KEY"])
   print("valid")' path/to/evidence.json
   ```
   An invalid digest or signature raises `EvidenceError`. Each `resiliencyDrift` entry names the node (`elementId`), the
   cloud resource (`resourceId`), the `property`, the `expected` and `actual`
   values, the provider field read (`evidenceField`) and any pattern roles the
   node hosts.
3. Confirm the value at the provider, read-only:
   - AWS RDS: `aws rds describe-db-instances --db-instance-identifier <id>`
     (`MultiAZ`, `StorageEncrypted`, `BackupRetentionPeriod`).
   - Azure: `az resource show --ids <resourceId>` (`zones`, and
     `properties.encryption.services` or `properties.backupPolicy`).
   - GCP Cloud SQL: `gcloud sql instances describe <name>`
     (`settings.availabilityType`).
4. If the provider agrees, the estate is out of line with the model: raise a
   change to make the resource zone-redundant, encrypted or retain backups for
   longer, with the owner of the element named in the finding. Until it lands,
   the model is wrong, so either keep the finding visible or lower the
   declaration in a reviewed pull request, which may then fail the conformance
   gate and need an exception (part B.3).
5. If the provider disagrees, the inventory is stale or the connector did not
   report the field: rerun the cloud sync, then drift. A field that is never
   reported shows as `resiliencyNotObservable` instead.
6. `resiliencyNotObservable` entries are capabilities no verified field shows
   (for example Cosmos DB continuous backup, GCP default disk encryption, or
   any OCI resource). They are not compliant: confirm them by other means and
   record the result with the change that relies on them.
7. Alert in Cribl when `drift.report` has `resiliency_high` above zero.

---

## Runbook 17: Orphaned Components and Deletion Records

When a model tree no longer contains a component, the model aligner logs it
and, if the component is the source's own (its description's last line is
`Source: <source> | Type: ...`), marks it. A component still missing 7 days
later is deleted in every environment and audited as `ardoq.component.deleted`
with `reason=orphan`, `trigger=automatic`; no manual clean-up is needed.
Components of other sources and components added by hand are never deleted.

- **Breaker.** If more than 20% of a source's own unmarked components go
  missing in one run, nothing is deleted and `aligner.deletion_breaker.tripped`
  is audited. Check the connector's read (credentials, scope, pagination)
  before the next run; the orphans are marked again once the read is complete.
- **Accepting a deliberate removal.** If the removal is real (a subscription
  or account was decommissioned), the breaker trips on every run until you
  accept it. The components it held back are kept in sync state. Accept them
  with the source name and the workspace ID typed twice:
  ```bash
  python -m ardoq_sync.main --operation accept_orphans --workspace-id <id> \
    --sources AWS --confirm <id>
  ```
  or run the Databricks sync job with `operation=accept_orphans` and the same
  parameters. The run audits `aligner.orphans.accepted`; the next sync marks
  nothing new, and the components are deleted 7 days later unless they return.
  It fails with exit code 1 if nothing is withheld for that workspace and
  source, or if the confirmation does not match (audited as
  `aligner.orphans.acceptance_cancelled`). Run it when no sync is running where
  you can; the Databricks job's single concurrent run guarantees that. If a sync
  is running, its state is joined with the acceptance when it saves
  (`state.merged`), so the acceptance is not lost.
- **The catalogue breaker.** The sync also compares each source's items with
  its stored catalogue, before any tree is built. If more than 20% of them go
  missing in one run, `lifecycle.deletion_breaker.tripped` is audited and that
  run keeps the source's Bronze tree, canonical batch and cross-workspace links
  as they were, and does not publish it; its tree is still pushed, and the
  aligner's breaker guards its components. The items held back are kept in sync
  state under `lifecycle_withheld`. The same `accept_orphans` command accepts
  them, with the aligner's components when both tripped: the items are marked
  stale from then, the next run publishes the source again, and they leave the
  catalogue 7 days later unless they return. The audit event carries
  `accepted_items`. Until you accept, the breaker trips on every run.
- **A kind a source cannot list.** A source that is refused an optional
  listing (Microsoft Entra ID's Conditional Access policies; Oracle Cloud's
  dynamic groups, policies and identity domains) deletes nothing and trips no
  breaker, for as long as the refusal lasts (ADR 0056). No age limit ends it,
  so it is said in each of these places on every run:
  - the sync's log, at the end of the push where the breaker's warning is: one
    warning a kind, `Components of the kind '<kind>' could not be listed, and
    have not been since <date> (last read: <day>)`, with the count and what
    became of them;
  - the audit event `sync.kind.unread`, one a kind and run, with
    `workspace_id`, `source`, `kind`, `since`, `last_read`, `state` and
    `count`: alert on it as on `aligner.deletion_breaker.tripped`;
  - sync state, under `unread_kinds` beside `aligner_withheld`, by
    `<workspace>|<source>` and kind: `unread_since`, `last_read`, `state` and
    `count`;
  - Ardoq, where each component of the kind says `Not read since <date>`, or
    `Not read since an unknown date`, in its description;
  - Bronze and the canonical model, where each record of the kind carries
    `not_read_since`.
  `state` is `carried` when the last whole read of the kind was put back in
  the tree (it is kept in a file of its own under `carried_kinds/` beside the
  state file), `spared` when that file is gone or altered and Ardoq and Bronze
  keep what they last held, `withheld` when Bronze could not supply the kind
  either and the source's Bronze copy, canonical batch and links keep what they
  had for the run, and `absent` when nothing is held of the kind. Grant the
  permission the connector's warning names; the next run that lists the kind
  replaces what was kept and clears the entry. Switching the source off, or
  removing the kind from those it may go without, clears it too.
- **Rows ServiceNow holds back.** ServiceNow leaves out the rows the account
  may not read, without an error, and still counts them. Nothing of the types
  such a table gives is marked or deleted (ADR 0085), so an application taken
  away from the account stays in Ardoq, and so does one that was really deleted
  while another is hidden. The kinds are said in the places listed above, with
  the reason `not every row of <table> is known to have been given` and at most
  three tables; the log of the source names every short table with the
  least number of rows that are missing. `ServiceNow gave no count of the rows of` is another cause: something
  between the sync and ServiceNow drops the header `X-Total-Count`, every table
  counts as short, and it has to be let through. While configuration items are
  held back no resource is newly said to be missing from the CMDB. To end
  it, open the table's list in ServiceNow as an administrator and as the
  account, compare the two, and give the account the missing records, or the
  role that reads them. Classes that extend a class often have access rules of
  their own: on a stock instance `cmdb_read` was given 44 of 56 rows of
  `cmdb_ci_service`. If a record is meant to stay hidden, its table's
  components are never deleted by the sync: delete by hand in Ardoq one you know
  to be gone. While one is kept, its links to other workspaces stay, and so does
  every other link of the same kind to those workspaces, stale ones among them.
  Two things are not seen: a rule that filters rows before the
  query takes them out of the count as well, so give the account a role instead
  of filtering its rows; and a count or a status made from a short table, such as
  a vulnerability status, covers only the rows that were given.
- **A read held for something of no type.** When Azure Resource Graph lists
  a resource with neither an ID nor a type, the sync cannot tell what it is,
  so for that run it takes every type the Azure source holds for unread
  (ADR 0062): no Azure component is newly marked as an orphan or deleted, an
  orphan mark already running keeps its date, a component the tree lacks is
  kept and says `Not read since`, no reference the source owns and none of
  its threat links is removed, and Bronze and the canonical model keep what
  they last held of what the read lacks. It is said once a run for the
  source:
  - the connector's warning, `Skipped <n> Azure resources with neither an ID
    nor a type`;
  - at the end of the push, `[Azure] <n> resource(s) were read with neither
    an ID nor a type, as on every run since <date>`, with how many
    components the read lacks are kept;
  - the audit event `sync.read.held`, with `workspace_id`, `source`,
    `untyped`, `since` and `count`: alert on it as on `sync.kind.unread`;
  - sync state, under `unread_kinds` by `<workspace>|<source>`, as `held`.
  The types it holds for that alone get no `sync.kind.unread` line of their
  own. A hold that lasts holds every Azure deletion for as long as it lasts:
  what was deleted in Azure stays in Ardoq, saying it was not read, and its
  grace period starts only at the first read that names a type for every
  resource. To find the rows, run the connector's Resource Graph query
  (`Resources | project id, name, type, kind, location, resourceGroup, tags,
  properties, zones`) over the subscription as the reader identity and keep
  those whose `id` and `type` are empty: their `name` and `resourceGroup` say
  which resources they are. Have the cause fixed, or move those resources
  out of the subscription the reader reads; the next run that lists a type
  for everything clears the hold and the state, and marking resumes. Accepting
  orphans does not end a hold.
- **OpenShift's kinds (ADR 0063).** With `feature.kubernetes_openshift.enabled`
  on, the Kubernetes source names a kind it could not list in the same way:
  - routes, where a cluster refuses the route listing in any namespace kept,
    usually because the reader's role leaves the rule for routes out;
  - installed operators, where a cluster refuses the listing of Operator
    Lifecycle Manager's `subscriptions` or `clusterserviceversions`, or has
    more than the 500 operators kept: those beyond the first 500 in namespace
    and name order were read and are not pushed. With subscriptions refused,
    the operators are made from their cluster service versions alone and say
    `Not reported` for package, channel, catalogue, approval and state; the
    log's warning names the subscription listing. Grant `list` of
    `subscriptions` as `examples/sample-estate/kubernetes/reader-openshift.yaml`
    does, and keep credentials out of a subscription's `spec.config` as it
    says. Either kind unread in one cluster is unread for the whole source,
    so while any cluster's role leaves routes or subscriptions out, a
    namespace deleted from any cluster, or a cluster taken off the list, that
    holds a route or an operator stays in Ardoq, unmarked and with no
    `Not read since` line of its own, as under "A component that holds one
    that stays" below, until every cluster lists the kind again;
  - with `feature.openshift_cluster_manager.enabled` also on, the clusters Red
    Hat's cluster manager lists, whenever that reading is unmade (the service
    account missing or refused, or Red Hat unreachable), and, with a service
    account configured, the clusters read in the cluster too: a cluster taken
    off `KUBERNETES_CLUSTERS` meanwhile is kept until a reading succeeds.
    Each cluster then says `Not reported` in `OpenShift_Cluster_Manager_Record`
    and its `ROSA_*` fields keep what they held, so it stays on the report
    `Red Hat OpenShift Service on AWS Clusters`, which lists a cluster while
    `ROSA_Cluster_Manager_ID` is not empty. The summary's line for these two
    kinds says they could not be confirmed because Red Hat's cluster manager
    was not read, and the event carries that as `cause`: grant or restore the
    service account, or wait for Red Hat, rather than the reader's role. Where
    it says instead that no reading could tell whether a cluster Red Hat lists
    is one read here, a cluster's `ClusterVersion` was refused and a record
    states an ID and no address; one warning counts such records, and the
    next run that reads the cluster's ID settles them.
- **Two components with one identity key.** `ardoq.identity.key_conflict`
  (`keys`, `components`) says that more than one component of an identity
  source carries the same `Identity key:` line in a workspace, usually because
  a component was copied by hand. The sync renames, marks and deletes none of
  them and logs no name. Find them in Ardoq by the key line of the description,
  delete the copy, and the next run goes on as usual.
- **A source that returns nothing.** A tree source that returns no tree at all
  is still aligned: every component it left in the workspace is an orphan, so
  the aligner's breaker trips and names them. Accept them as above when the
  source was decommissioned. A source whose tree is empty because it could not
  list its kinds, as an AWS account whose every region refuses the network
  listings, is aligned as one with a tree: its components of a kind it could
  not list are spared, say `Not read since`, and keep any orphan mark's day,
  and only those of a kind it listed may be marked and deleted. Its kinds are
  said in each of the places above from its first empty run, with `state`
  `withheld`, as its Bronze copy and canonical batch keep what they had, or
  `absent` when it holds nothing anywhere.
- **A component that holds one that stays.** Ardoq deletes no component that
  holds one it keeps. A component of the source that holds a spared one, as a
  region's root or a cluster, is kept with it, neither marked nor deleted
  while anything under it is spared. Of two components of the source that
  share a name, only the one that holds a spared one is kept so: the name is
  marked, and once it is due the other is deleted. An orphan that is due is
  asked to go in every environment, and each environment's Ardoq keeps one
  that still holds a component that stays there: one marked later, one a
  person put under it in that environment alone, or one of the source's own
  that only that environment holds, as a policy a secondary environment kept
  after the primary lost it. Such a name keeps its mark and its day, and the
  log says `<n> <source> orphan(s) due are left where each holds a component
  that stays, in <environments>; they keep their mark until it goes: <name>
  (<environment>)`, with at most ten names and `and <n> more`; the
  `aligner.orphans.left` event carries `count`, `environments` and `names`.
  A source whose names are hidden has them counted and never named. So does
  one that returned no tree, unless its last tree showed its names, which
  sync state records under `aligner_names_hidden`: then they are counted
  only when one of its components in the primary environment carries a
  person's key or the primary environment no longer holds one of them. A
  state saved before that record was kept records no last tree, and the
  source's names are counted until its next tree. The
  run's `deleted <n> <source> orphan(s)` counts only what Ardoq deleted in
  every environment, and only those are named among the types deleted. An
  environment that cannot be reached is caught up when it is reached again;
  what that catch-up must leave, as it holds a component that stays there or
  is a duplicate that is kept (Runbook 40),
  is logged once a run for each workspace as `DRIFT ALERT: <environment>
  keeps <n> orphan(s) in workspace '<workspace>' that its catch-up could not
  delete`, with their names, or with none when one of them carries a
  person's key; the environment stays drifted after a full run, and the
  catch-up asks again on each run. To remove such an orphan, move or delete what holds it, in the
  environment the line names; it goes on the next run.
- **Marks are kept by name.** A component of a type the run could not read
  spares every component of its source by that name, whatever its type, until
  a run reads the type: a bucket named like a spared policy is neither marked
  nor deleted meanwhile. Each environment judges its own components by name
  and owner, since their ids differ from one environment to the next. A
  marked name the primary environment still bears as another source's
  component, or one made by hand, after the source's own was removed there,
  loses its mark: delete the source's component of that name by hand in any
  other environment that still holds it.
- **Components that shared a name.** Nodes of one tree that share a name are
  pushed as `<name> (<parent's name>)`, with a short digest when that is still
  not unique. Earlier releases wrote them all to one component; that component
  is now an orphan of its source and is deleted after 7 days. If the renamed
  components are more than 20% of the source's own, the breaker trips once;
  accept the removal as above.
- **A namesake that comes or goes.** Such a name depends on what else the
  tree holds: the day a second `Payments` is read, the first is pushed as
  `Payments (Retail)`, and the day it leaves, as `Payments` again. The run
  keeps what the last push named each node (`pushed_names` in sync state) and
  renames the component in place by its `_id` before it pushes, so it keeps
  its references and the fields set by hand and is no orphan (ADR 0069).
  **That is done in two environments only: the one the run reads, which is
  the primary, or production where the primary is masked and production
  holds real names; and the primary.** Every other environment is pushed by
  name, as before: there the node makes a new component, the old one is
  marked and deleted after the days of grace, and what people added to the
  old one there goes with it. The
  log says `renamed <n> component(s) in place to the name each is told apart
  from a namesake by now`, and `ardoq.duplicate_names.renamed` carries the
  count. What to know:
  1. The first run after the upgrade has no record yet. A namesake that comes
     or goes in that one run makes a new component and leaves the old one to
     age out, as before. The same holds for the one run after the record
     was dropped: `the record of the names the last push gave is not read`
     (`aligner.pushed_names.dropped`). With `cause` `places`, the run reads
     another environment, or has another primary, than the record was
     written for: the masking switch was turned, an environment was added
     above the primary, or an address or an organisation's label changed.
     With `cause` `form`, the state holds a record this release does not
     write. Nothing is to be done in either case: that run's push writes
     the record anew, and the next run renames in place again.
  2. `<n> component(s) keep the name the last push gave them, though a
     namesake came or went` (`ardoq.duplicate_names.kept`) means a rename was
     not made. The node is pushed under the name it had
     (`aligner.duplicate_names.kept_earlier`), so no second component is made
     for it, and each run tries the rename again. Every environment is
     pushed under that earlier name for the run, also those pushed by name.
     There are two causes:
     - **The name it would take is held** by a component of the source that
       no node is pushed under any more, such as what a node that left, or a
       resource its source renamed, has left. Nothing is to be done: that component ages out as
       an orphan, and the run after renames in place. To have it sooner,
       delete that component in Ardoq.
     - **Two components of the source hold the name it has.** The log then
       also says `push failed for workspace`: Ardoq refuses a push by a name
       two components hold, and the tree is not pushed until one is gone.
       To find the two:
       1. In the log of that run, read the warning `Workspace '<id>' in
          <host>: the components with the _id <id>, <id> are all the
          source's and all hold one name a node was pushed under`. It names
          the workspace, the environment's host and each component's `_id`,
          never a name.
       2. In that environment, open the workspace and search for the two:
          both show the same name, of the type and under the parent the
          source gives them, and a description that ends in the same
          `Source: <source> | Type: <type>` line. To be sure which is which,
          list the workspace's components through the API the sync itself
          reads, `GET /api/v2/components?rootWorkspace=<workspace id>`, and
          take the two whose `_id` the warning names.
       3. Keep the one with the references and the fields people set; move
          onto it what the other holds, and delete the other.
       The next run renames the one that is left in place and pushes the
       tree. Do not delete both, and do not rename either by hand.
  3. A rename is written into the sync state before it is sent, by the
     component's `_id`, with a mark of the name the component had and one
     of the name it is given (digits of a digest, never a name), under a
     name of the environment that no two
     environments share: its host, with the port and the path where its
     address has them, and a digest of its organisation's label where it
     has one. If the log says `renaming CALM components failed; the tree is
     not pushed this run` with `could not be written in the sync state`, the
     state file could not be saved: check the volume that holds it. Nothing
     was renamed. A run that finds a rename written down, because the run
     before was stopped, first reads the components named, in the primary
     and in the environment the run reads, and makes its record what they
     hold. Where the two are two environments, the primary is renamed
     first; a run stopped between them left a rename the primary made and
     the other did not, and the next run makes it there from what was
     written down. `what an earlier run renamed could not be read; the tree
     is not pushed this run` and `the names an earlier run left could not
     be written in the sync state; the tree is not pushed this run` say
     that it could not, and the next run tries again: check the two
     environments, or the volume. `<n> rename(s) an earlier run wrote down
     as begun are let go` (`ardoq.duplicate_names.let_go`) means what was
     written down no longer fits what Ardoq holds: the component is gone,
     is another source's, or stands under a name the rename neither found
     nor gave. Nothing is to be done; each such node is found by its name.
     A component renamed by hand after a run was stopped, to a name that
     run neither found nor gave, is let go in this way: where the node's
     name is free a new component is made, and the one renamed by hand
     ages out.
  4. An environment that is neither the one the run reads nor the primary
     is asked no rename for a namesake, whether it answered the last run or
     not, and nothing is kept for it. One that does not answer is not
     pushed that run, as with any drift, and is pushed by name by the next.
     If the environment the run reads or the primary refuses a rename, the
     tree is not pushed to any environment that run, and the next run
     tries again.
  5. `the record of the names this push gave is too large to keep`
     (`aligner.pushed_names.not_kept`): a tree's record passed 8 MiB, or all
     of them 24 MiB. A namesake that comes or goes then makes a new
     component, as before the record. Tell the platform team.
  6. A resource its source renamed is not renamed in place: it is a new
     component, and the old one ages out as an orphan.
  7. A state reset keeps the record. A restore of a workspace from a backup
     drops it for the sources of that workspace, in that workspace only,
     since the workspace then holds the names of the backup: their next run
     renames nothing by it and writes it anew. The workspace may be named
     by the configured ID or by the ID its environment knows it by: the
     record is dropped either way. A run that was going while the restore
     was made writes back neither that record (`state.pushed_names.dropped`)
     nor the record of the tree's Bronze copy (`state.tree_copies.dropped`),
     so its next run spares what the tree lacks until a push has left its
     copy.
  8. A name too long for its digest ends between two words now. A component
     under the old form is renamed in place and counted by
     `ardoq.cut_names.renamed`, with the other names cut inside a word.
  9. After `feature.environment_masking.enabled` is turned off, an
     environment that held pseudonyms and is neither the one the run reads
     nor the primary can keep a component under a pseudonym for good: the
     one a node had there before it was renamed in place, where that
     rename was made within the seven days before the switch. No run
     deletes it, since the primary holds no component under that
     pseudonym to list. A week after the switch, look in that environment
     for components of the source whose name is still a pseudonym
     (`masked-...`), and remove them by hand.
- **Threat intelligence.** A `Threat Intelligence` component the tree no
  longer carries is removed with the tree's orphans only when every enabled
  provider answered without an error and no other connector pushes a tree to
  the same workspace. Otherwise it stays until those conditions hold.
- **The IriusRisk knowledge base** belongs to the source `IriusRiskLibrary`,
  not to the IriusRisk threat-model tree, so the tree's sync never marks it.
- **Stopping deletion.** Turn `feature.aligner_orphan_deletion.enabled` off.
  Nothing a model tree lacks is then newly marked or deleted, for any source or
  cloud. Each run says so in a warning, `No component a model tree no longer
  holds is deleted`, and in the audit event `aligner.deletion.off`: alert on it,
  so that a switch is not left off by oversight.
  1. Everything else goes on. Trees are pushed, names another owner holds are
     qualified, and renamed components keep their place (ADR 0088). A run reads
     the flags when it starts, so a change counts from the next run.
  2. Links that are no longer stated are kept too, and so are closed security
     findings. One thing is still replaced each run: the records of the
     differences between the designs and what runs. To keep those as well, turn
     `feature.model_aligner.enabled` off instead.
  3. The seven days start over with each run made while a flag is off. What was
     marked before is then deleted only after both flags have been on, and it
     still missing, for seven days. A paused job starts nothing over: let one
     run start with a flag off before the first with both on.
  4. The first run with both on removes the links that are no longer stated, which
     have no seven days, and catches up an environment that missed a deletion. While
     a source is held back, by a breaker or for a read that may be partial, that
     environment waits.
  5. Neither flag stops a push or a rename. To leave a source's components as
     they are, turn its own flag off. Neither governs the items of a flat
     catalogue, whose clean-up has the same period and breaker.
- **Restoring a deleted component.** Restore the workspace from the backup
  before the deletion (Runbook 3), in the environment concerned.
- **Finding what was deleted.** Every deletion the platform makes, automatic or
  operator-requested, is one audit event per item: `ardoq.component.deleted`,
  `ardoq.reference.deleted` or `ardoq.workspace.deleted`, with the environment's
  host, `workspace_id`, `item`, `reason` (`sync`, `orphan`, `catalog_gc`,
  `stale_link`, `purge`, `restore`, `workspace_delete`) and `trigger`
  (`automatic` or `operator`). A purge emits one event per component.

---

## Runbook 18: Upgrading to Hardened URL Validation, Registry Keys and Atomic Restores

**When to use:** the first deployment of the URL, registry-key and single-request restore hardening release.

**Before deploying:**
1. **URLs.** Every URL named value must be `https` under a public DNS name
   (configuration guide, "URL values"). Plain `http` URLs and hosts under
   `.localhost`, `.local` or `.internal` now stop the configuration load, and
   sessions follow no redirect, so give each service's final URL. Check with
   `python -m ardoq_sync.main --verify-secrets`, which names the key at fault.
2. **Registries.** If `TYPE_REGISTRY` is set in APIM, check its keys against
   what the connectors emit (Runbook 6, step 4), and rename
   `IriusRisk_Threat_0`, `IriusRisk_Countermeasure_0` and `IriusRisk_Weakness_0`
   to `IriusRiskLibrary_...`.
3. **Pattern library.** A policy's `patternsDir` is now relative to its
   architecture repository and must stay inside it. For a library kept outside
   the repository, pass `--patterns` to the gate, the engine and the drift CLI,
   and set `REFERENCE_PATTERNS_PATH` for the sync.
4. **Gateway.** Apply Terraform (Runbook 15). The catch-all operations become
   `/api/*`, and `/healthz` and `/readyz` become public operations.
5. **API image.** Rebuild it; the package now requires PyJWT 2.14 or later.
6. **Ardoq contract.** A restore now sends creates and updates in one request.
   Confirm that shape against a sandbox tenant before relying on a restore:
   ```bash
   export ARDOQ_CONTRACT_URL=https://<sandbox>.ardoq.com ARDOQ_CONTRACT_TOKEN=...
   export ARDOQ_CONTRACT_WORKSPACE=<scratch workspace id> ARDOQ_CONTRACT_ALLOW_WRITES=yes
   export ARDOQ_CONTRACT_COMPONENT_TYPE=<component type id>
   pytest tests/test_contract_ardoq.py -v -k Restore
   ```

**After the first run:**
7. **Renamed components.** Search the audit log for
   `aligner.deletion_breaker.tripped`. If it tripped because same-named
   components were renamed, accept the removal (Runbook 17).
8. **Backups.** A workspace whose ID is not a lower-case token of at most 96
   characters starts a new backup chain under its new key, with a full backup.
   Its earlier files stay in storage under the old name and are no longer
   listed for it, because the old name could not tell two such workspaces
   apart. If one must stay restorable and you know which workspace wrote it,
   rename it to start with the key Runbook 3 prints.
9. **API clients.** A cursor issued before the upgrade is refused once with
   `400 cursor-mismatch`; restart the listing. A conflict between operations of
   different kinds is `409 engine-busy`.
10. **`--continuous` hosts.** The process now exits with code 1 when
    `SYNC_SCHEDULE_OWNER` cannot be read; let the service manager restart it.

**Rollback:** let active API jobs finish, then redeploy the previous wheel and
image. The state file and the catalogs are read by both releases. The previous
release does not list backups filed under a digest key, and it treats a job
this release created as holding no concurrency key.

## Runbook 19: The Canonical Data Model

**When to use:** to turn on the canonical data model, provision its job, correct
a false match, replay a batch, or recover the pipeline
([ADR 0015](adr/0015-canonical-data-model-and-provenance.md)).

**Pending:** the job's own identity still has to pass CI and run in a
workspace. Read section F before the next Terraform apply with
`enable_canonical_medallion_dag = true`.

### A. Turn it on

1. `DBFS_BASE_PATH` must be under `/Volumes/`. To run the tasks inside the
   sync, Unity Catalog publishing must also work (Runbook 12):
   `DATABRICKS_HOST`, `DATABRICKS_SQL_WAREHOUSE_ID` and `UNITY_CATALOG_CATALOG`.
   With the job, the sync only stages files and needs no warehouse of its own.
2. To run the tasks inside the sync, leave `CANONICAL_EXECUTION` unset (`sync`).
   The five schemas must exist, and the sync identity needs `USE_SCHEMA`,
   `CREATE_TABLE`, `MODIFY` and `SELECT` on them, and in a deployment that masks
   its views `CREATE_FUNCTION` on the Gold schema.
3. To run them in the canonical job instead, give the job an identity of its
   own first. It reads no API Management value, so it needs no access there.
   1. Create an Entra ID application and service principal for the job, apart
      from the sync's, with no Azure role. Create a client secret for it.
   2. Create a Databricks secret scope that holds only this identity's secrets,
      for example `databricks secrets create-scope ardoq-sync-canonical`. Put
      the client secret in it with
      `databricks secrets put-secret ardoq-sync-canonical canonical-client-secret`.
      Never use the sync's scope: `READ` on a scope reads every secret in it.
      With Cribl forwarding, put a Cribl token in this scope too. Put the job's
      own evidence signing key there as well, a new random value and never the
      sync's `HMAC_SALT_KEY`:
      `databricks secrets put-secret ardoq-sync-canonical canonical-evidence-signing-key`.
   3. Apply Terraform (Runbook 15) with:
      - `enable_canonical_medallion_dag = true`;
      - `canonical_service_principal_application_id` and
        `canonical_secret_scope`, and `canonical_client_secret_key` unless the
        key is `canonical-client-secret`;
      - `dbfs_base_path` set to the sync's `DBFS_BASE_PATH`;
      - the reader groups in `canonical_consumer_groups` and
        `canonical_exposure_reader_groups`, the stewards in
        `canonical_steward_groups`;
      - `canonical_signing_key_key`, the signing key's key in that scope;
      - with Cribl, `canonical_cribl_ingest_url` and `canonical_cribl_token_key`;
      - any rule overrides in `canonical_match_registry` and
        `canonical_survivorship_registry`. `scripts/bootstrap_platform.py`
        writes both from the same files as the named values.

   Terraform adds the service principal to the workspace and creates:
   - its warehouse (2X-Small, serverless) and `READ` on its scope;
   - the five schemas, with its grants on them;
   - its grants on the staging volume (read and write) and the wheel's
     volume (read);
   - the pipeline and the job, both run as it;
   - the readers' and stewards' grants.

   Terraform also sets `CANONICAL_EXECUTION` to `job` and
   `DATABRICKS_DLT_PIPELINE_ID` for the sync. The job's tasks read their
   settings from the cluster's environment
   (`ARDOQ_SYNC_CANONICAL_SETTINGS=environment`), never from API Management.
   They read no feature flag: provisioning the job turns the model on for it.
   Keep `canonical_schemas` equal to any `CANONICAL_SCHEMA_*` named values. A
   plan stops when the service principal is the sync's or the scope is
   `secret_scope`. If the service principal is already in the workspace,
   import it first:
   `terraform import 'databricks_service_principal.canonical[0]' <its Databricks ID>`.
4. Turn on `feature.canonical_data_model.enabled`. The next sync stages its
   records, and audits `canonical.publish.success` or
   `canonical.publish.failure`.
5. With the job, the first apply cannot make two kinds of grant, because the
   job has not yet created their tables. These are the grants on the three
   views (Task 5 creates them) and the stewards' table grants (Tasks 1, 2
   and 4 create those tables). Apply again after the job's first successful
   run.

### B. Keep two records apart (stewards)

A false match joins two records that are different things. Insert one row
into `<catalog>.02b_silver_identity.entity_match_exclusions`:
`node_id_a` and `node_id_b` are the two records as `<source>:<record ID>`
(either order), with `reason`, `excluded_by` and `excluded_at`. The next
identity run splits the entity:

- the side holding the record that minted the ID keeps it;
- the other side gets its own ID, its earlier one if it had one;
- a `SPLIT` event is recorded in `entity_merge_history`.

The exclusion also holds through third records. To allow the join again,
delete the row; the next run merges them and records a `MERGE`.

With the job, the groups in `canonical_steward_groups` may write this table
only. They may also read what they review: `quarantine_items`,
`entity_match_candidates`, `entity_merge_history` and
`canonical_entity_survivorship_quarantine`. They run the statement on a
warehouse they may use.

### C. Replay a batch or re-run a task

- **Inside the sync.** Rerun the sync; files a failed load left in
  `canonical_stage/` load first.
- **What is loaded.** A run's files are staged under
  `canonical_stage/.staging-<run>/`, renamed to `canonical_stage/<run>/` and
  then marked with an empty `_COMMITTED` file. Only a marked folder is loaded.
  A folder without the marker, left by a commit that stopped between the
  rename and the marker, is never loaded: each run logs it, audits
  `canonical.stage.unmarked_batch` with its `batch_id`, and removes it once it
  is a day old. The source's next run stages its records again.
- **A batch older than what is loaded.** When a batch is replayed after a newer
  one was loaded, Tasks 2 to 5 run as of the newest batch the warehouse holds,
  never of the replayed one.
- **In the job.** Run the canonical job, or one step with
  `ardoq-sync --operation canonical_<task>`. Tasks 2 to 5 run as of the latest
  batch in the cleansed tables. Running one again repeats its work and adds no
  duplicate: Bronze takes a run once, history keeps an event once, and the
  crosswalk and facts are `MERGE`d.
- **A step that fails** with `canonical.task.failure` stops the steps after it
  and leaves its tables as they were. Read the `stage` in the event and the
  error in the step's log.
- **A task that names a table lacking `delta.enableChangeDataFeed`** fails at
  `setup`. Set it with
  `ALTER TABLE <table> SET TBLPROPERTIES ('delta.enableChangeDataFeed' = 'true')`,
  then rerun.

A Task 5 failure at the stage `stored_rows` means the rows of a heavy Gold view
could not be written (ADR 0083). Everything else of the task was done and the
batch is logged. The log and the audit event `canonical.stored_rows.failure`
name the view and the kind of the error. That view and the ones after it in
`src/ardoq_sync/canonical/stored_views.py` serve the rows of the pass before.
Where a view has a column that says how sure a row is, that column says `Not
read` (`high_privilege` says `Not reported`), and the column with the reason,
where there is one, names the run. Nine views have no such column and say
nothing of the age of a row: `vw_data_flows_current`, `vw_hosting_current`,
`vw_architecture_findings_current`, `vw_architecture_finding_resources_current`,
`vw_application_decisions_current`, `vw_application_recovery_objectives_current`,
`vw_application_scorecards_current`,
`vw_application_scorecard_findings_current` and
`vw_application_product_capabilities_current`. Hold their `batch_id` or
`last_seen_batch_id` against the newest batch. Fix the cause, most often a
warehouse that stopped or a grant of the canonical identity on the Gold schema,
and run Task 5 again: each table is replaced whole, so running it twice changes
nothing.

On a first install there is no pass before. The view whose write was refused is
then not there, and Task 5 stops at the first view that reads it: the data quality
tables are not written and the batch is not logged. The stage is `stored_rows` all
the same, the log names the stage it stopped at, and the way out is the same.

The first Task 5 after the upgrade to stored rows changes each of these views
once and takes longer, by about 80 seconds in the run that was timed. That run
stored one view fewer than the list holds now and sent no comments of the views.

After a rollback to a release without stored rows, or when an entry is taken off
the list, the table of that view stays. Nothing reads it and no reader is granted
it, but it holds unmasked rows, and nothing refreshes or removes them. First let
Task 5 of the release or the list that is to stay succeed, so that the view no
longer reads the table. Then, as the canonical identity, drop it:

```sql
DROP TABLE IF EXISTS <catalog>.<gold schema>.<view>__rows;
```

After a rollback do so for each view of the list, and drop
`<catalog>.<gold schema>.stored_rows_newest` as well. Do not drop a table while a
view reads it: the view answers nothing until Task 5 has run again.

### D. Full refresh of the pipeline

A full refresh is safe. The pipeline owns only
`canonical_entity_survivorship` and its quarantine, and rebuilds both from
the cleansed tables and the crosswalk. `canonical_entity`, its history in
`dim_entity`, and the Gold facts are job tables, so a refresh does not touch
them. The job's own `pipeline_task` never asks for one.

### E. Move an existing job to its own identity

A canonical job provisioned before the dedicated-identity layout ran as the sync's service
principal, which owns the tables and views its runs created.

1. Apply Terraform as in A.3. The job and the pipeline then run as the
   canonical identity, and the sync identity loses its grants on the five
   schemas.
2. As a metastore admin or the current owner, make the canonical identity the
   owner of every table and view in the five schemas. Task 5 alters the Gold
   views, which only their owner may do. List the objects with
   `SHOW TABLES IN <catalog>.<schema>`, then transfer each one:
   ``ALTER TABLE <catalog>.<schema>.<table> OWNER TO `<application ID>` ``
   (`ALTER VIEW` for a view). A non-production workspace can instead drop the
   tables and let the job recreate them. That loses the crosswalk's IDs, so
   never do it in production.
3. Run the canonical job and check that every step audits
   `canonical.task.success`. A step that fails on a permission names its table
   in the step's log; check that table's owner with `DESCRIBE TABLE EXTENDED`.

### F. Confirming the dedicated canonical identity in a live workspace

**Status:** Terraform for the dedicated canonical service principal passed `terraform fmt -check` and `terraform validate` in CI on 2026-11-20. Steps 1 to 4 and 6 to 8 were run in a non-production Azure Databricks workspace on 2026-12-17 ([testing guide](testing.md)); step 5 did not apply, since the identity created every table itself, and no steward group was set. Until step 9, production, control P21 stays Partial.

**Until then:**
- The wheel can ship on its own. A job cluster without
  `ARDOQ_SYNC_CANONICAL_SETTINGS`, such as an earlier single-identity job,
  still loads its settings from API Management and reads the feature flag.
- With `enable_canonical_medallion_dag = true`, a Terraform plan
  stops at its precondition until `canonical_service_principal_application_id`
  and `canonical_secret_scope` are set. Don't set the flag to `false` to get
  past it: that destroys the job and the pipeline. Apply unrelated
  infrastructure changes before enabling the dedicated identity, or finish steps 1 and 2
  first.

**Steps**, in a non-production workspace first:
1. **Identity and scope.** Create the service principal, its client secret and
   a secret scope holding only its secrets (section A.3, steps 1 and 2).
2. **Variables.** Set `canonical_service_principal_application_id`,
   `canonical_secret_scope` and `canonical_steward_groups`, and with Cribl
   `canonical_cribl_ingest_url` and `canonical_cribl_token_key`. With
   `scripts/bootstrap_platform.py`, add them to the parameter file's
   `databricks.canonical` section and regenerate `terraform.tfvars`.
3. **CI.** `terraform fmt -check` and `terraform validate` must pass. Check these canonical identity resources during validation:
   - `databricks_service_principal.canonical`;
   - `databricks_secret_acl.canonical`;
   - `databricks_sql_endpoint.canonical` and
     `databricks_permissions.canonical_warehouse`;
   - the `databricks_grant` resources `canonical_identity_*`, one of them on a
     `volume`;
   - `canonical_steward_*`.
4. **Plan, then apply.** The plan should:
   - add the identity, its secret ACL, its warehouse, and the grants of
     step 3;
   - change the job and the pipeline to run as the identity, with the job's
     new environment;
   - destroy `databricks_grant.sync_canonical_schemas`, the sync identity's
     grants on the five schemas.

   If it replaces the pipeline rather than updating it, the next update
   rebuilds the snapshot, which loses nothing (section D). Optionally, turn off
   `feature.canonical_data_model.enabled` first, so no sync stages files until
   step 6. A job run that starts before step 5 fails at Gold and leaves its
   tables as they were.
5. **Ownership.** Transfer the tables and views the sync identity created to
   the new identity (section E, step 2). Only the Gold views strictly need it:
   Task 5 runs `ALTER VIEW`, which only an owner may run. Transfer the rest
   too, so that one identity owns the whole model.
6. **Run the job.** Run it manually. Every step must audit
   `canonical.task.success`, and each step's log must say
   `runs on the settings of its environment`. The pipeline update must also
   succeed. This run is also the first on a warehouse for the canonical SQL statements: the pivot's window
   aggregate, `LEFT ANTI JOIN` and `sha2` in Task 2's resolved records, and
   `RLIKE` on the owner. The job has a batch to load only after a sync has
   pushed a source to Ardoq: the sync stages no source whose tree did not
   reach Ardoq, and a run without a batch succeeds having loaded nothing.
7. **Apply again.** The second apply makes the grants on the three views and
   the stewards' table grants, now that the job has created those tables.
8. **Check the grants.**
   - For each of the five schemas, `` SHOW GRANTS `<sync application ID>` ON SCHEMA <catalog>.<schema> ``
     lists nothing, except `USE SCHEMA` on the Gold schema, which the sync
     needs to read `vw_app_site_rotation_compliance`.
   - `SHOW GRANTS ON TABLE <catalog>.02b_silver_identity.entity_match_exclusions`
     shows `SELECT` and `MODIFY` for the steward groups only, beside the
     owner.
9. **Production.** Repeat steps 1 to 8 there.

**When it passes, record it:**
- [control matrix](control_mapping_matrix.md): update P21's note and status;
- [ADR 0015](adr/0015-canonical-data-model-and-provenance.md): add a dated verification note;
- `CHANGELOG.md`: add the verification note.

**If it fails:** fix the Terraform and apply again; a canonical failure never
fails a sync. To go back to the sync identity, apply the previous single-identity Terraform configuration. The objects the new identity owns then need their
ownership transferred back, as in section E.

**Rollback:**
1. Turn off `feature.canonical_data_model.enabled`. Syncs stop staging, and
   behave as before.
2. Set `enable_canonical_medallion_dag = false` to remove the job, the
   pipeline, the canonical identity's warehouse and its grants. The schemas and
   their data stay until an operator drops them.

---

## Runbook 20: Connect a VMware vCenter

**When to use:** to add a vSphere estate (vCenter 7.0 Update 2 or later) to the
sync.

**Steps:**
1. Create a vCenter account for the sync and give it the **Read-only** role on
   the vCenter, propagated to its children. Store its password, or a session
   token, in Key Vault.
2. Add a `sources.vmware` section to the bootstrap parameter file
   (`vcenterUrl`, and `apiUser` with `apiPassword`, or `apiToken`), and the
   `ardoq.workspaces.vmware` workspace ID, then regenerate and deploy the named
   values (Runbook 00). `vcenterUrl` must be `https` with a DNS name: an IP
   address, or a name under `.local` or `.internal`, stops the configuration
   load. Put a TLS endpoint with a public DNS name in front of a vCenter that
   has neither.
3. Turn on `connector.vmware.enabled` in LaunchDarkly.
4. Run one sync of the source and check its log:
   ```bash
   python -m ardoq_sync.main --sources VMware
   ```
   `Fetched <n> VMware inventory items` and `Built resource tree` mean it read
   the estate. `VMware Fetch Failed` means the source failed for that run and
   nothing of it was pushed or deleted; `run.complete` names it under
   `failed_sources`. A `401` is the account or token; `more than 50000 <kind>
   items` is an estate above the per-kind bound.
5. Check `vmware_tree_raw.json` under `DBFS_BASE_PATH`, which drift
   (Runbook 14) and the product diagrams (Runbook 21) read.

**Rollback:** turn off `connector.vmware.enabled`. The components already
pushed stay until the model aligner finds them orphaned (Runbook 17).

### Azure Migrate beside or in place of vCenter (ADR 0064)

**Turning it on.** Set `AZURE_MIGRATE_SUBSCRIPTION_ID`, have the owner assign
the engine's identity the reader role of
`examples/sample-estate/azure/azure-migrate-reader-role.json`, and turn on
`feature.vmware_azure_migrate.enabled`. Beside a vCenter that is already read
this keeps every component: each is matched by its name, which does not
change. Each machine's record ID in Bronze and the canonical model changes
once, from vCenter's ID to the instance UUID.

**A warning that machines are kept apart.** The source compares the vCenter
it reads with the vCenter of each Azure Migrate machine by the vCenter's own
instance UUID, so the name Azure Migrate has for a vCenter, an address or an
alias, does not matter. Three warnings can follow.
- `were matched to the vCenter read by the vCenter's instance UUID`: nothing
  to do. Azure Migrate knows the vCenter by another name than
  `VMWARE_VCENTER_URL` gives; the machines are merged.
- `belong to another vCenter, by that vCenter's own instance UUID; they are
  kept apart`: clones or restored machines in another vCenter, rightly
  components of their own.
- `belong to a vCenter of another name ... could not be compared by instance
  UUID`: the two were compared by name, because vCenter did not report its own
  instance UUID (it is older than 8.0 Update 1 or refused the request; the log
  says `vCenter did not report its own instance UUID`) or Azure Migrate's
  listing of vCenters holds none. A few machines are clones in another
  vCenter. Every machine means one vCenter under two names, and each machine
  shows twice. In order of preference:
  1. Upgrade vCenter to 8.0 Update 1 or later, or let the source's account
     read the service content; the next run merges the machines.
  2. Give `VMWARE_VCENTER_URL` the name Azure Migrate has (`docs/testing.md`
     gives the command that lists each vCenter's `fqdn` and `instanceUuid`).
     This is not always possible: the URL may not be an address, a name of
     one label or a name under `.local` or `.internal`.
  3. Read that vCenter from one of the two alone: clear the vCenter URL, or
     turn `feature.vmware_azure_migrate.enabled` off.
  The second components are then orphans and age out (Runbook 17).

**A listing that is refused.** `could not be listed` for SQL Server instances,
databases, web applications or datastores deletes nothing: the components last
read of those kinds stay, each saying `Not read since` the day, and the run's
summary names the kinds (Runbook 17, "A kind a source cannot list"). Give the
identity the read it lacks; the next run that lists the kind removes the note.

A listing of sites, machines or vCenters that is refused fails the reading, as
does one that `names a next page outside its scope`, which is a link to
another subscription or resource group and is never followed. Alone, the
source is skipped for the run and nothing of it changes. Beside vCenter the
log says `Continuing without Azure Migrate` and the run pushes vCenter's tree:
- the SQL Server instances, databases and web applications last read stay,
  each saying `Not read since` the day;
- what vCenter stopped listing is marked and removed after the days of grace
  as on any run, except a machine that holds one of those kept workloads,
  which stays until Azure Migrate is read again;
- the machines of other vCenters, with their datacenters, hosts, networks and
  datastores, which Azure Migrate alone draws, are held: they stay in Ardoq
  and in Bronze, marked as not read, for as long as Azure Migrate cannot be
  read, and the first read that succeeds judges them again (Runbook 17). The
  same holds for the datastores of other vCenters while a site's hosts cannot
  be listed beside vCenter. Restore the identity's reads.

This rests on the record of the source's last Bronze copy, which the run keeps
from the first run with the flag on beside vCenter. A run that fails without a
record it can trust logs `The last Bronze copy is not used to tell what is
gone` and holds every machine, host, datacenter, group, network and datastore,
vCenter's own as well, until a run has pushed the tree with its copy again.

**Rows of an export that could not be read.** `rows of an Azure Migrate export
of dependencies could not be read and were left out` means the file held rows
the source would not take, such as a port or a count that is no number. The
other rows are drawn, the run goes on, and the export counts as read in part.
`could not be drawn and are taken as not read` says the same of a whole site
or one machine, which then says `Not reported` and shows its last read.

**Values left out whole.** `Azure Migrate: <n> <kind> value(s) were left out
whole: <reason>.` is logged once a run for each kind, with the reason that
kind is left out for:

- an application's name, version or vendor, a server product or its version,
  a datacenter, a database's or a web application's name: `each begins with a
  word longer than such a value is kept, and no word is cut`. A longer value
  of several words is cut between two of them and is not counted;
- a web binding: `each has a part longer than such a part can be, a space in
  a part, or a host that holds a colon and is no IPv6 address`;
- a vCenter's name: `each is longer than 200 characters, holds a space, or has
  a label that is empty or longer than 63 characters`. It is counted once for
  its vCenter, however many machines name it.

A dependency's process says the same as `<n> process name(s) of the dependency
exports were left out whole: each begins with a word longer than a process
name is kept, and no word is cut`. A value is kept whole or not at all, as
masking replaces a name only whole (ADR 0061), and the line never holds the
value. A binding left out is counted in its site's `... and <n> more`, a
machine's software count still counts an application whose name was left
out, and a datacenter whose vCenter's name was left out is named `Datacenter
not reported`. A machine's `VMware_Installed_Software_Count` may therefore be
more than its rows in `vw_vmware_installed_software_current`: the count is of
the applications Azure Migrate reported with a name, while the view lists each
`name version (vendor)` once, without the names left out, and at most 500 of
them a machine.

**An export of dependencies that is refused.** With
`feature.vmware_azure_migrate_dependencies.enabled` on, the log line
`Azure Migrate dependencies were not read: the export answered status 403`
(or `401`) means the engine's identity may not call
`Microsoft.OffAzure/vmwareSites/exportDependencies/action`. The source does
not fail and no other site is asked in that run. Every machine says
`Not reported`; one whose dependencies an earlier export read shows them with
the day in `VMware_Dependency_Last_Read`, and the run warns that they are
`shown as last read`.
1. Check that the owner assigned the role of
   `examples/sample-estate/azure/azure-migrate-dependency-export-role.json` to
   the engine's identity on the scope of the Azure Migrate project. The sync
   grants nothing, and the reader role does not hold the action.
2. If the identity is not to hold it, turn the flag off. The eleven
   `VMware_Dependency_*` fields are then neither written nor emptied, and the
   references already in Ardoq stay.
3. Any other reason is in the same line, by its kind and never with an
   address: a status of the export or of the file, `ConnectionError`, a file
   `outside Azure Blob Storage`, or a bound of the file. The file's address and
   its signature are in no log line; do not add one to a ticket either.

**A dependency that has ended.** The counts, the lists and
`vw_vmware_dependencies_current` follow the last export that was read. The
reference between the two machines stays through the first whole read that no
longer lists the pair, whose description then says `Not stated since <day>`,
and is removed by the second, at most 1,000 in a run (audit event
`sync.tree_references.removed`). A read that is not whole removes nothing: an
export that was not read, a row left out, a machine that calls more than 200
others, or rows that `name a server by a name or an address two servers
share`, which a warning counts; a row names the server its own site
discovered before another site's server of the same name or private address,
so only an alias neither its site nor the whole estate holds once makes a
read not whole. A server whose dependency analysis is off keeps the
references last kept of it together with those its peers report since, and
its counts, lists and rows of `vw_vmware_dependencies_current` say the same
calls, under `VMware_Dependency_Last_Read`, the day of the oldest read they
join; a reference to a server of the tree that no export can name (one
Azure Migrate no longer discovers or marks deleted) is kept as last kept,
and its caller's counts and rows count it as a call to that server, its row
dated in `last_read`, rather than as one to an outside address; a
reference deleted by hand is written again while what is kept states it:
switch the server's analysis on, or let vCenter stop listing the server, and
the next two whole reads decide. A machine of another vCenter keeps what was
last kept of it for as long as the discovery cannot be read. A
reference whose description lacks the line `Source: VMware | Synced
reference` was drawn by hand or by another source and is never removed; the
audit event `sync.tree_references.by_hand` counts them. Nothing is removed
while the aligner or the deletion of orphans is switched off.

**The dependencies' reference type is refused.** With
`feature.vmware_azure_migrate_dependencies.enabled` on, the job fails at start
with `VMWARE_DEPENDENCY_REFERENCE_TYPE must not be the reference type of ...`
when the setting names the type another reference type setting names: the
sync removes the references of this type that a tree no longer states, and
would take the others for them. With the flag off the setting refuses
nothing. Give it a type of its own, `Depends On` unless set, before switching
the flag on, and add that type to the VMware workspace's model; until the
model holds it, no dependency is drawn and one warning counts them.

**Changing from vCenter to Azure Migrate alone.** Run both together first and
compare the names of machines, hosts and datacenters in the two readings.
Azure Migrate reports no clusters, so alone it moves every host and machine
beneath "<datacenter> (clusters not reported)", and the clusters, the
datastores no disk uses and what only vCenter fills go. A component whose name
differs between the readings is removed and created anew, and what people
added to it in Ardoq goes with it.

---

## Runbook 21: Draw the Technology-Product Diagrams

**When to use:** to see which technology products the estate runs, how many
instances each has and how they relate, as C4 diagrams.

**Steps:**
1. Copy the sync's staged files (`<source>_tree_raw.json` and
   `<source>_raw.json` under `DBFS_BASE_PATH`) to a directory, or point at the
   volume path.
2. Draw them, with the architecture model when you want its declared
   relationships too:
   ```bash
   python -m ardoq_sync.architecture.diagrams --products \
     --inventory <dir> --out <out-dir> [<repository-or-manifest>]
   ```
   The output is `c4-products-landscape.mmd`, one
   `c4-products-container-<vendor>.mmd` per vendor, one
   `c4-product-<product>.mmd` per product, `products-workspace.dsl`, and
   `products-workspace.lucid`, a Lucid Standard Import package of the landscape
   and one page per vendor (Runbook 25).
3. To keep them under review, commit the output and run the same command with
   `--check` in CI; it exits 1 when the inventory has changed.

**If it fails:** `holds no technology products` means the directory has no
staged file, or only context such as accounts and regions. `exceeds the
268435456-byte limit`, `is not a list of records` and `resolves outside the
inventory directory` name the file to replace. More than 5,000 products stops
the command; draw a subset of the sources' files. `Standard Import packages are
limited here to 1572864` means the Lucid package of so many products would be too
large for Lucid; draw a subset of the sources' files.

---

## Runbook 22: Genie Spaces and Data Quality Remediation

**When to use:** to give the Architecture Review Board, product owners, business
owners or the C-suite a Databricks Genie space, or to find and chase the
attributes sources are missing (ADR 0019, ADR 0020).

**Steps:**
1. Check the warehouse runs Databricks Runtime 17.3 or later; without it the
   metric views are absent and each publish audits
   `unity_catalog.semantics.failure`.
2. Print a persona's space and the grants its readers need:
   ```bash
   python -m ardoq_sync.canonical.genie_ontology --catalog <catalog> \
     --read-schema <UNITY_CATALOG_SCHEMA> --persona arb
   ```
   Personas are `arb`, `product_owner`, `business_owner` and `c_suite`; without
   `--persona` the command prints the whole ontology, with each space's
   `grants`.
3. Put each persona's groups in `databricks.genie` of the parameter file
   (`genie_<persona>_groups` in Terraform) and apply: Terraform grants each group
   `USE CATALOG`, `USE SCHEMA` and `SELECT` on exactly the objects in its
   space's `grants.select`, because Genie runs each question with the asker's own
   permissions. Product owner groups are exposure readers, so they read the
   objects in `grants.restricted` (ADR 0021). The grants fail until Task 5 and
   the read model have created the objects; apply again afterwards.
4. Create the space with `databricks genie create-space --json`, passing
   `warehouse_id`, `title`, `description`, `parent_path` and the printed
   `serialized_space` as a string.
5. For data quality, map `data_quality_score`, `data_quality_status` and
   `missing_required_fields` in `ATTRIBUTE_REGISTRY`; the next sync stamps every
   scored node. In Ardoq, broadcast to `Survey_Owner_Email` where the score is
   below 100.
6. Read the scores: `vw_data_quality_dimension_scores` per source in Gold, the
   entities to fix in `vw_data_quality_entity_scorecard`, and each run's pushed
   nodes and signed dimensions in `v_evidence_data_quality`. To check a
   `canonical_data_quality` envelope's HMAC, use the canonical key; every other
   category uses `HMAC_SALT_KEY`.

**If it fails:** an empty scorecard means Task 5 has not run since the upgrade.
A Genie answer that names a missing table means the group lacks `SELECT` on it.
`data_quality.evaluated` missing from the audit trail with a logged `Could not
read data quality` means the views exist but the read failed; Task 5 still
published.

## Runbook 23: Connect ServiceNow, Dog-Tags, TBM FinOps and Data Quality Exceptions

**When:** the CMDB, the dog-tag and TBM spend are to reach Ardoq and the
canonical model ([ADR 0022](adr/0022-servicenow-cmdb-dog-tag-and-csdm-alignment.md),
[ADR 0023](adr/0023-apptio-cloudability-tbm-finops-and-dq-exceptions.md)).

**Steps:**

1. In ServiceNow, create an OAuth application (client credentials) or a service
   account with read access to `cmdb_ci_business_app`, `sn_tech_product`, the CI
   class tables, `cmdb_key_value`, `cmdb_rel_ci` and, for FinOps, the TBM cost
   table. Rows the ACLs hide are not read. Prefer the OAuth application. A
   service account that signs in with a user and password must have **Web service
   access only** ticked (`web_service_access_only`) or hold the role
   `snc_basic_auth_api_access`: an instance that restricts basic authentication
   refuses the API requests of an ordinary account.
2. Put `SERVICENOW_INSTANCE_URL`, `SERVICENOW_ARDOQ_WORKSPACE_ID` and the
   credentials in API Management (the bootstrap's `sources.servicenow` section
   writes them as Key Vault references). Set `SERVICENOW_TBM_COST_TABLE` for
   FinOps, and `SERVICENOW_CI_CLASSES` only to read other classes.
3. In Ardoq, build the ServiceNow workspace's metamodel: the CSDM
   component types `TYPE_REGISTRY` names and the three reference types. Put
   their numbers in `SERVICENOW_DISCOVERY_RUNTIME_REFERENCE_TYPE`,
   `SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE` and
   `SERVICENOW_DOG_TAG_TECH_PRODUCT_REFERENCE_TYPE`; the bootstrap checks they
   exist.
4. Turn on `connector.servicenow.enabled`, then
   `feature.servicenow_runtime_links.enabled` and `feature.dog_tag_links.enabled`
   when the links are wanted.
5. Tag the estate: put the dog-tag (`dog-tag`, `dog_tag`, `dogtag`, `u_dog_tag`
   or the `-apm` and `-trmp` forms) on cloud resources, vSphere objects, AWX host
   variables, GitHub topics (`dog-tag-apm12345`) and manifest `fields`.
6. With the canonical model on, the first Task 4 and Task 5 after the upgrade
   add the new columns to existing tables (`canonical.survivorship.evolved`,
   `canonical.gold.evolved`) and open a new `dim_entity` version of every entity.
7. Set `canonical_stale_discovery_days` (Terraform) or
   `CANONICAL_STALE_DISCOVERY_DAYS` (inside the sync) when 14 days is not the
   right threshold for a stale Discovery CI.
8. Read the findings: `vw_data_quality_exceptions` in Gold, or
   `GET /api/v1/data-quality-exceptions?severity[eq]=HIGH`; each row names the
   source, record, entity, dog-tag and field, and what to do. Spend is in
   `mv_finops_tbm_posture`; sum amounts per `currency_code`.

**If it fails:** a ServiceNow source that fails every run with a redirect means
the instance URL or the OAuth endpoint sends to a login page: check the URL and
the client's grant type. A `401` with a user and password that are right means the
instance restricts basic authentication
(`glide.authenticate.basic_auth.restriction.enforce` is `true`) and the account is
not allowed: its system log says `denied basic-auth API call for interactive-login
user`. Tick **Web service access only** on the account or use OAuth; do not turn
the restriction off. Unresolved dog-tag links mean a tag names an
`APMnnnnn` no Business Application holds (`ORPHAN_APM_DOG_TAG`). A run log
`Column ... already exists` after the upgrade means another process altered the
table between the read of its columns and the `ALTER TABLE`; run the task again.
A `PHANTOM_CMDB_CI` for every CI of one provider means that provider's connector
read nothing this run.

---

## Runbook 24: Ardoq Custom Fields, Workspace Field Checks and Catalogue Keys

Since ADR 0024 every field the sync publishes travels in the component body's
`customFields`, is checked against the fields the workspace context gives the
component's type, and is emptied when its source stops supplying it.

1. **Confirm the contract on each Ardoq organisation.** The checks of custom
   fields, of the null that empties one and of the workspace context passed
   against a sandbox tenant on 2026-11-22 (ADR 0024); repeat them before the first
   sync to another organisation and after an Ardoq upgrade. In a scratch workspace whose
   component type carries two Text fields, run:
   ```bash
   export ARDOQ_CONTRACT_URL=https://<tenant>.ardoq.com ARDOQ_CONTRACT_TOKEN=...
   export ARDOQ_CONTRACT_WORKSPACE=<scratch workspace> ARDOQ_CONTRACT_ALLOW_WRITES=yes
   export ARDOQ_CONTRACT_COMPONENT_TYPE=<type id>
   export ARDOQ_CONTRACT_TEXT_FIELD=<api key> ARDOQ_CONTRACT_SECOND_TEXT_FIELD=<api key>
   pytest tests/test_contract_ardoq.py -v -k CustomField
   ```
   All three checks must pass: the context lists the type's fields, an upsert
   leaves the fields it does not name (Survey answers) as they were, and a null
   empties a field. If the second fails, do not release: a sync would erase
   Survey answers. If the third fails, turn
   `feature.clear_unsourced_fields.enabled` off until it is resolved.
2. **Give every type the fields it should carry.** A run log
   `Field(s) [...] are not writable fields of their component type in the model of
   workspace '<id>'` names fields a type's model lacks, or holds calculated or
   read-only; they were not published. Add them to the type in Ardoq,
   or stop mapping them.
3. **Expect stale values to be emptied.** The first run after the upgrade sends as
   empty every sync-owned field (every `ATTRIBUTE_REGISTRY` target,
   `Survey_Owner_Email`, the two risk scores) that a type holds and the source no
   longer supplies, hand edits included. Survey answer fields and fields no registry
   maps are never sent.
4. **Default mappings.** A published `ATTRIBUTE_REGISTRY` no longer removes the
   built-in mappings (dog-tag, CSDM and TBM fields). A run log `The fields of
   workspace '<id>' could not be read, so the default-mapped field(s) [...] were
   not published` means the context read failed: check the token's access to
   `GET /api/v2/workspaces/{id}/context`.
5. **Catalogue keys.** Add a `trmp` column (Markdown) or key (JSON, YAML) to
   `10-standards/` with each standard's ServiceNow Technology Product key; the
   canonical model then joins the standard to its product.

**If it fails:** a pull request failing with `trmp must be a Technology Product
key` has a value that is not `TRMP` and five or more digits; one failing with
`is given to ... each standard has its own` gives one key to two standards.

---

## Runbook 25: Connect Lucidchart and Import the Generated Diagrams

**When to use:** to bring the Lucidchart documents architects draw into Ardoq, or
to open the generated C4 and product views in Lucidchart (ADR 0026).

**Steps to connect Lucidchart:**
1. Sign in to Lucid as the integration user whose documents, and documents shared
   with it, should be synced, and create an API key with the `DocumentReadonly`
   grant (`DocumentAdmin` includes it). The key reads exactly what that user can
   read; there is no document or folder filter. Store it in Key Vault.
2. Add a `sources.lucidchart` section to the bootstrap parameter file with
   `apiKey`, and `baseUrl` only when Lucid gives you an endpoint other than
   `https://api.lucid.co`; add `ardoq.workspaces.lucidchart`, or leave it out to
   use the default workspace. Regenerate and deploy the named values (Runbook 00).
3. In each Ardoq environment, give the Lucidchart workspace the component types
   `Diagram`, `Diagram Page` and `Diagram Element`, or map
   `Lucidchart_LucidchartDocument_0`, `Lucidchart_LucidchartPage_1`,
   `Lucidchart_LucidchartShape` and `Lucidchart_LucidchartGroup` to types of
   your own in `TYPE_REGISTRY`. To give shapes that declare a C4 level their own
   types, add keys such as `Lucidchart_Container`; to type one nesting depth,
   `Lucidchart_<depth>`. Both are tried before the type-only keys.
4. Turn on `connector.lucidchart.enabled` in LaunchDarkly.
5. Run one sync of the source and check its log:
   ```bash
   python -m ardoq_sync.main --sources Lucidchart
   ```
   `Found <n> Lucidchart documents`, `Read <n> Lucidchart documents` and `Built
   Lucidchart tree` mean it read them. `Lucidchart document <id> vanished after
   the search; skipping it` is a document deleted while the run read the others.
   Any `Lucidchart ... failed` message means the source failed for that run and
   nothing of it was pushed, deleted or staged: `status 401` is the key, `status
   403` a document the key's user cannot read (or one deleted mid-run, which the
   next run no longer lists), `status 429` Lucid's rate limit after retries,
   `pointed its next search page at another host` a pagination link the sync
   refused to follow with the key.
6. In Lucidchart, give shapes that stand for architecture elements custom data:
   `c4_level` (`Context`, `Container`, `Component`, `Code`, `DeploymentNode` or
   `InfrastructureNode`), `owner_email`, `application_criticality`,
   `data_sensitivity` and `dog-tag` (`APMnnnnn`, `TRMPnnnnn`). The next run
   carries them.

**Steps to import a generated package:**
1. Regenerate the views (Runbook 7 or 21); `workspace.lucid` and
   `products-workspace.lucid` are written beside the Mermaid and Structurizr
   files, without contacting Lucid.
2. Import a package as a new Lucidchart document, with `product=lucidchart` as a
   form field of the request:
   ```bash
   curl https://api.lucid.co/documents \
     --header "Authorization: Bearer $LUCID_TOKEN" \
     --header 'Lucid-Api-Version: 1' \
     --form 'file=@workspace.lucid;type=x-application/vnd.lucid.standardImport' \
     --form 'title=Customer Platform C4' \
     --form 'product=lucidchart'
   ```
   The import needs a key or token allowed to create documents (`DocumentEdit`),
   which the sync's read-only key is not; use your own.
3. Treat the imported document as a view: change the model in Git and
   regenerate. A pull request whose `11-diagrams/workspace.lucid` changes carries
   a `No risk impact:` line, as any architecture repository change does.

**If it fails:** `--check` reporting `workspace.lucid does not match the model`
means the model changed; regenerate and commit. A package from another platform's
zlib holding the same `document.json` is reported current. `Standard Import
packages are limited here to 1572864` means the views do not fit one package.

`Workspace '<id>': <n> component(s) keep a name an earlier release cut inside a
word` means that many Lucidchart components still carry the name a release
before ADR 0026's note of 2026-12-22 gave them, a text cut at 250 characters
inside a word, and the sync could not rename them in place: two components of
the source hold that old name, two shapes were cut to it, or another component
already holds the new one. The run renames, marks and removes none of them, the
deletion breaker does not count them, and the warning and
`ardoq.cut_names.kept` come back each run until it is answered; neither names a
component. In DEV and QA a component carrying the masking mark of the old
name counts as holding it, whatever name it is held under. Where the line is
logged for an environment other than the one the run reads, and that one
renamed its own component, nothing is kept: the old name is marked as an
orphan and that environment's components under it are deleted after the days
of grace. In the workspace that line names, list the components of the
Lucidchart source and find each pair of one name, or the component whose name
is the start of a longer one's. Move what the pair's references and hand-set
fields need onto one of them and delete the other, or rename the one that holds
the new name by hand; where two shapes were cut to one name, move what the old
component holds onto the shapes' new components and delete it. The next run
renames what is left, logs `renamed <n> component(s) in place` and stops
warning.

**Rollback:** turn off `connector.lucidchart.enabled`. The components already
pushed stay until the model aligner finds them orphaned (Runbook 17).

## Runbook 26: Run and Secure the Read-Only MCP Server

**When to use:** to let an assistant that speaks the Model Context Protocol read
the estate: the sources, the canonical entities, the findings of the signed
evidence and the data quality exceptions (ADR 0028). The server reads only. It
holds no Ardoq token and no connector secret, and no tool starts an operation.

**Steps to try it locally:**
1. Install the package with the `api` extra, then start the server over seeded
   data and send it a handshake:
   ```bash
   pip install -e '.[api]'
   printf '%s\n' \
     '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"shell","version":"1"}}}' \
     '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
     '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
     | ardoq-sync-mcp --dev-seeded
   ```
   Each answer is one line of JSON on stdout. Logs are on stderr.
2. To inspect a C4 repository offline, add `--architecture-path <path>` or set
   `ARDOQ_MCP_ARCHITECTURE_PATH`. With only that, the server offers the one tool
   `inspect_architecture_model`.

**Steps to read a deployed environment from a workstation:**
1. Sign in so that `DefaultAzureCredential` finds your identity (`az login`). The
   server reads as you: you need `CAN USE` on the SQL warehouse and `SELECT` on
   the read schema's views and, for the canonical tools, on the Gold views. It
   holds no credential of its own.
2. Set the API's own settings and start it:
   ```bash
   export ARDOQ_API_DATABRICKS_HOST=https://adb-<id>.<n>.azuredatabricks.net
   export ARDOQ_API_SQL_WAREHOUSE_ID=<warehouse id>
   export ARDOQ_API_UNITY_CATALOG_SCHEMA=<catalog>.<read schema>
   export ARDOQ_API_CANONICAL_GOLD_SCHEMA=<catalog>.<gold schema>   # optional
   ardoq-sync-mcp
   ```
3. Register the command with your assistant as a stdio MCP server, with those
   variables in its environment.
4. Threat exposures stay withheld unless you also set
   `ARDOQ_MCP_ALLOW_EXPOSURES=true`. Set it only for people who may read the
   threat-intelligence evidence.

**Steps to serve it from the API:**
1. Set `api_expose_mcp = true` in `terraform.tfvars` and apply; the bootstrap
   writes it from `api.exposeMcp` in the parameter file. Terraform sets
   `ARDOQ_API_EXPOSE_MCP=true` on the API and, with the canonical model on,
   grants the API identity `SELECT` on the six Gold views the tools read. Those
   grants fail until the canonical job has created the views; apply again after
   its first run.
2. Give callers the `sync.read` scope, and `intel.read` only to those who may
   read exposures. Publish `POST /api/v1/mcp` through API Management as the other
   routes are.
3. Point the assistant at `https://<gateway>/api/v1/mcp` as a Streamable HTTP
   server with a bearer token. No `Idempotency-Key` is needed. A batch costs the
   caller's rate limit one request for each message it holds. A browser client
   must be served from the API's own host over https: any other `Origin` is
   answered 403.
4. Check it:
   ```bash
   curl -sS https://<gateway>/api/v1/mcp \
     --header "Authorization: Bearer $TOKEN" --header 'Content-Type: application/json' \
     --data '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
   ```

**If it fails:** `Cannot start the MCP server: ardoq-sync-mcp needs pydantic`
means the package was installed without the `api` extra. `Nothing to serve`
means none of `--dev-seeded`, the Databricks
settings or a model path was given. `404` on the route means
`ARDOQ_API_EXPOSE_MCP` is not `true` on that deployment. `403` with
`insufficient-scope` means the token lacks `sync.read`. A tool answering
`The canonical model's Gold schema is not configured` needs
`ARDOQ_API_CANONICAL_GOLD_SCHEMA`; one answering `The tool could not read its
data` usually lacks `SELECT` on a view, and the server's log names the statement
that failed. `insufficient-scope` inside a tool result means exposures were
asked for without `intel.read`; without it an entity is also returned without
its `exploitation_state` and `inherent_risk_score`. `429` on a batch means the
caller has fewer requests left than the batch holds messages; `Retry-After`
says when to send it again, and its absence means the batch holds more
messages than the caller's whole limit and must be made smaller.
`403` with an `Origin` header means the origin is not the API's own host on
https.

**Rollback:** set `api_expose_mcp = false` and apply: the route stops existing
and the Gold grants are removed. Locally, stop the process. Nothing else changes,
because the server wrote nothing.

---

## Runbook 27: Upgrading to 500-Operation Batch Chunking, Compact Evidence and Per-Message MCP Rate Limits

**When to use:** the first deployment of the 500-operation batch pacing, compact 16 MiB evidence publishing and per-message MCP rate-limiting release ([ADR 0027](adr/0027-immutable-engine-settings-and-composed-sync-manager.md)).
No named value has to change. Three defaults did, and one audit event is new.

**Before deploying:**
1. **Batches.** A push now sends 500 operations in a request, 200 ms apart, where
   it sent 100 a second apart. If `ARDOQ_BATCH_SIZE` or `ARDOQ_BATCH_DELAY_MS`
   is set in APIM, that value still applies; `ARDOQ_BATCH_SIZE` now accepts up
   to 5000. To keep the old pace, set `ARDOQ_BATCH_SIZE=100` and
   `ARDOQ_BATCH_DELAY_MS=1000`. No result kept in this repository shows the new
   defaults on an Ardoq tenant ([What is proven](evidence.md)). A tenant with a
   lower rate limit may answer `429`: watch the first run's log, and raise the
   delay or lower the size if it appears.
2. **Evidence.** Envelopes are written as compact JSON and published up to
   16 MiB. Anything that reads evidence files must parse JSON, not rely on its
   layout. Digests and signatures are computed over the content as before, so
   Runbook 9 verifies old and new files alike.
3. **MCP.** `ardoq-sync-mcp` needs the `api` extra. A client that sent a batch
   to `POST /api/v1/mcp` is now charged one request for each message. A browser
   client must be served from the API's own host over https.

**After deploying:**
1. Alert on the audit event `read_model.evidence.skipped`. It carries the `file`
   and the `reason`: `IntegrationError` for an envelope over 16 MiB or
   unreadable, `EvidenceError` for one whose digest does not match,
   a JSON error's type (`JSONDecodeError`) for one that does not parse,
   `SecurityError` for a path outside the evidence folder, `NotAnEnvelope`,
   `DuplicateIntelKey` or `IntelKeyNotText` for a threat intelligence envelope
   in which two intel objects share a key or a key is not text, and
   `ExceedsInlineResult` for one over 24 MiB once it is a JSON string, which the
   API could not read back. While it fires, the API serves the envelope before
   the one that was skipped.
2. Cross-workspace links are reconciled for all the workspaces a source
   workspace links to in one pass. A target workspace that cannot be read is
   logged as `Cross-workspace links to '<workspace>' were not reconciled` and
   left out, in every environment, while the rest are written. The pass then
   fails: a secondary environment retries it and is marked as drifted, and for
   the primary the log says `reconciling each alone` and each workspace is tried
   by itself, so one workspace's failure is named and the others still
   reconcile.
3. To let the bootstrap own the MCP switch, set `api.exposeMcp` in the parameter
   file; it is written to `terraform.tfvars` as `api_expose_mcp`.

**Rollback:** deploy the previous wheel. Evidence written as compact JSON stays
readable by it. Envelopes between 5 and 16 MiB that were published stay in the
`evidence` table; the previous release would not have published them, and reads
them as it reads any other row.

## Runbook 28: AI Control Tower, Shadow AI, AI Governance and the AI Gateway

**When to use:** to bring AI systems into the sync
([ADR 0030](adr/0030-servicenow-ai-control-tower-and-finos-aigf-governance.md)). Every
step is optional and independent; with neither flag on, a sync reads and pushes
what it did before; the canonical model still classes a CI of an AI class the
CMDB read returns as an AI entity.

**Roll out in this order.** First run the canonical job on the new wheel
(Runbook 19): it adds the four `ai_*` columns and refreshes the Gold and
evidence views. Then deploy the API and MCP image, whose entity reads select
those columns and fail on a view that lacks them. Then apply Terraform. The
first canonical run rewrites every `canonical_entity` row once, because each
row's provenance gains the four attributes; allow for that in its duration and
in what reads the change data feed. The three AI findings do not wait for a
flag: once ServiceNow has records, a discovered Azure or GCP AI resource it does
not hold is reported as `SHADOW_AI_RESOURCE` from the first canonical run.

**Confirmed on a live instance, 2026-12-16.** The default AI product model,
digital asset and AI CI tables exist on a ServiceNow developer instance and are
read, with an asset's links to its product model and its CI
(`docs/testing.md`). Those tables hold no risk tier and no approval status: on
that instance the two were read from columns added to the asset table,
`u_ai_risk_tier` and `u_ai_approval_status`.

**Not confirmed by the platform.** The asset-to-CI table, the names AI Control
Tower itself gives risk tier and approval status where it is licensed, Bedrock
agents and knowledge bases, the new registry defaults against an Ardoq
workspace and the AI Gateway registration were written from public
descriptions. Confirm each in a non-production environment and record what you
find as a dated note on ADR 0030.

**A. Read AI Control Tower from ServiceNow.**
1. On the instance, confirm each table the connector will ask for. A table the
   instance lacks fails the whole ServiceNow source for the run, and its
   workspace is left as it was.

   | Setting | Default | Confirm |
   |---|---|---|
   | `SERVICENOW_AI_PRODUCT_MODEL_TABLES` | `cmdb_ai_system_component_product_model,cmdb_ai_content_product_model` | An instance on the older model has `cmdb_ai_system_product_model` instead |
   | `SERVICENOW_AI_DIGITAL_ASSET_TABLES` | the four `alm_ai_*_digital_asset` tables | Each exists and the sync's account may read it |
   | `SERVICENOW_AI_CI_CLASSES` | `cmdb_ci_function_ai,cmdb_ci_appl_ai_application` | A subclass of either is read through its parent and classed as it. Another class added here is read with its tier and status but is not classed as a running AI system: it gets no hosting type and raises no `UNAPPROVED_AI_IN_PROD` |
   | `SERVICENOW_AI_ASSET_CI_TABLE` | none | The table that links a digital asset to its CIs; unset, only an asset's own `ci` reference is read |

   Set a layer to `none` to read none of it. In the bootstrap parameter file
   these are `sources.servicenow.aiProductModelTables`, `aiDigitalAssetTables`,
   `aiCiClasses` and `aiAssetCiTable` (Runbook 00).
2. In the ServiceNow workspace, create the component types AI Product Model, AI
   Digital Asset, AI Function and AI Application and the fields `AI_Risk_Tier`,
   `AI_Approval_Status`, `AI_Model_Family`, `AI_Hosting_Type`, `AI_System_ID`
   and `AI_Asset_Kind` (Runbook 24).
3. Turn `feature.servicenow_ai_control_tower.enabled` on in DEV and run a sync.
   Check that the log names no failed table, that the AI records carry a tier
   and a status, and that no AI record took the fallback component type. A tier
   the connector does not know is not stamped, and the run logs a warning with
   the count: correct the value in ServiceNow, or raise it. An approval status
   the connector does not know is kept as written and ranks as less favourable
   than `PENDING`; only `REJECTED` and `UNAPPROVED`, and the values read as
   them (Denied, Declined, Revoked, Not Approved, Not Requested, Cancelled,
   Withdrawn), raise `UNAPPROVED_AI_IN_PROD`. The AI tables are read before
   the CI classes, so a wrong table name fails the source early.

**B. Discover Bedrock resources.** Confirm in the AWS console that Cloud Control
lists `AWS::Bedrock::Agent`, `AWS::Bedrock::Guardrail` and
`AWS::Bedrock::KnowledgeBase` in each synced region and that the sync's role may
list them, then turn `feature.aws_ai_discovery.enabled` on. A type the region
does not support fails the AWS source for the run. Azure and GCP AI resources
are already read; they are now named as AI products.

**C. Declare AI governance in the architecture.** Add `aiGovernance` to each
element that is an AI system, or the decorator `ardoq-sync/ai-governance` in a
CALM source, and a policy of kind `ai-governance` in `policies/`
([Architecture as code](architecture_as_code.md)). Run the gate:

```bash
python -m ardoq_sync.architecture.policy_engine --patterns examples/reference-architectures <repository>
```

A violation names the FINOS AIGF mitigations it gives evidence for. A
time-boxed `policyExceptions` entry waives one, as for any rule; the pull
request then needs its `Policy change:` line. In a model with a runtime layer,
map every AI element and every dataset it is grounded on to a node: one mapped
to none fails the rule. Do not write `ai_risk_tier`, `ai_approval_status`,
`ai_system_id`, `ai_model_family` or `ai_hosting_type` in an element's `fields`
without a declaration behind it: the manifest is refused.

**D. Read the findings and the posture.** After the next canonical run
(Runbook 19):
1. `GET /api/v1/data-quality-exceptions?anomaly_code[in]=SHADOW_AI_RESOURCE,UNAPPROVED_AI_IN_PROD,RESTRICTED_DATA_TO_EXTERNAL_AI`
   lists the AI findings. `SHADOW_AI_RESOURCE` appears only once ServiceNow has
   staged records: before that every discovered resource would be one.
2. Apply Terraform so the persona groups may read `vw_ai_governance_current`
   and `mv_ai_governance_posture`, then ask Genie, for example, "How many AI
   systems are shadow AI, by model family?" Sum spend per `currency_code`
   (Runbook 22). The shadow and unapproved measures count what the findings of
   the same name report. A count sliced by fiscal period leaves out the
   entities with no cost in that period.
3. An entity quarantined under `known_ai_risk_tier` has a tier that is none of
   UNACCEPTABLE, HIGH, MEDIUM and LOW: correct it at its source.

**E. Put the MCP server behind ServiceNow's AI Gateway.** The server is the one
of Runbook 26: read-only, `POST /api/v1/mcp` published through API Management
with `api_expose_mcp = true`, callers holding the `sync.read` scope, and
`intel.read` for exposures. Nothing in its transport or authentication changes
for the gateway.
1. In ServiceNow, an administrator registers `https://<gateway>/api/v1/mcp` as
   an MCP server in AI Gateway, with a client whose tokens the API accepts as it
   accepts any caller's (Runbook 11).
2. Grant that client `sync.read` only, unless its agents must read exposures.
3. From the gateway, call `tools/list`, then `search_canonical_entities` with
   `ai_risk_tier` set to `HIGH`. A tier outside UNACCEPTABLE, HIGH, MEDIUM and
   LOW is refused as an invalid argument, and no statement is sent.

**Rollback:** turn the two flags off. The next sync reads no AI table and lists
no Bedrock type; the AI components age out as orphans of their source after the
7-day grace period (Runbook 17), and the four canonical columns stay, empty for
entities no source describes.

---

## Runbook 29: Ardoq Use Cases, the Setup Blueprint and the Readiness Audit

**When to use:** to set a tenant up for Ardoq's Enterprise Architecture use
cases, fourteen and the two of Runbook 30 where their ServiceNow products are
on, and to check, in every environment, that what they need is there
([ADR 0031](adr/0031-automated-ardoq-use-case-enablement-and-readiness-governance.md)). Ardoq's
REST API v2 documents no way to create workspaces, fields, surveys, broadcasts,
viewpoints or dashboards, so nothing here writes to Ardoq: people build what the
blueprint lists, and the platform checks it with GET requests only.

**Not confirmed by the platform.** The shape of Ardoq's report list, report and
report run, the workspace list's `values` and `_links`, and the field entries of
the workspace context were written from Ardoq's public descriptions and run only
against the test double. Run the report contract checks (`docs/testing.md`) in a
non-production tenant and record what you find as a dated note on ADR 0031.

**A. Write the blueprint.**

```bash
python scripts/bootstrap_platform.py --config params.json --export-ardoq-blueprint
```

It writes `.bootstrap/ardoq-use-case-blueprint.json` and
`.bootstrap/ardoq-use-case-setup-guide.md`: for each workspace its expected name,
component types and the fields each type should hold; the fifteen reference
types; and for each use case its reports, broadcasts, dashboards, surveys and
viewpoints. Both files hold names only, no secret, Key Vault identifier, URL or
ID, and are the same bytes on every run. An existing file is kept unless you add
`--overwrite`. Build what they list in Ardoq, then verify with the readiness audit below.

**B. Discover the workspace IDs.** Export each environment's token for the
length of the command only, as for `--verify-connectivity` (Runbook 00):

```bash
export ARDOQ_API_TOKEN_4=...   # production; 3 uat, 2 qa, 1 development
python scripts/bootstrap_platform.py --config params.json --discover-ardoq --out ardoq-block.json
unset ARDOQ_API_TOKEN_4
```

It prints a candidate `ardoq.workspaces` block, each environment's own IDs under
`ardoq.environments.<name>.workspaces` where they differ, and the reference types
whose names match. A role whose expected name matches no workspace, or more than
one, is listed as unmapped and left out: a wrong ID would send a source's tree
to another workspace. If your workspaces carry other names, set
`ardoq.readiness.workspaceNames.<role>` first. Review the block and copy it into the parameter file
yourself; the command changes no file but `--out`.

**C. Audit readiness before go-live.**

```bash
python scripts/bootstrap_platform.py --config params.json --audit-ardoq-readiness
```

One line per check, each `present`, `missing`, `ambiguous`, `unreachable` or
`not_configured`, by environment, workspace role and name. It exits `1` when a
required check is not present or an environment could not be audited, so it can
gate a release. A role with no workspace configured is `not_configured`, which
is not a gap. An environment whose token is not exported is reported as not
verified, which fails the command too. Set `ardoq.readiness.expectedReports` to check report names of your
own; blank checks the blueprint's. Threat intelligence's component types and
the `affects`, `targets` and `uses` reference types are checked only when the
parameter file has a `threatIntel.gti` or `threatIntel.sentinel` section.

**D. Keep checking from the job.** Set `ARDOQ_EXPECTED_REPORTS` if you changed
the report names, then either run the operation on demand:

```bash
python -m ardoq_sync.main --operation ardoq_readiness
```

or turn `feature.ardoq_readiness_audit.enabled` on in LaunchDarkly so every sync
checks after its pushes. Either writes signed `ardoq_readiness` evidence; the
flag's check is advisory, and a failure is logged and audited as
`ardoq.readiness.failed` without changing the sync's result. Each environment
is read by a worker of its own; after its first failed request, or once the
check has run for five minutes, nothing more is sent to it, not even the next
page of its report list, and the rest of its checks are `unreachable`. The job
checks threat intelligence's types only when a GTI or Sentinel provider is
enabled and configured. Fix its token or network and run the check again
before reading its other gaps. Read the newest result with:

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://<gateway>/api/v1/ardoq-readiness?status[in]=missing,ambiguous,unreachable&use_case=UC-03"
```

(scope `sync.read`), or ask an assistant through the MCP tool
`get_ardoq_use_case_readiness` with a use case and an environment (Runbook 26).
Both read `v_evidence_ardoq_readiness`; neither reaches Ardoq.

**E. Keep the registries small.** The built-in type and attribute registries
cover all twenty-two workspaces (`src/ardoq_sync/default_registries.py`). Publish
only the keys you rename in `TYPE_REGISTRY` and `ATTRIBUTE_REGISTRY`; the
example parameter file shows overrides only. A default field is still published
only where the workspace context confirms the type holds it (Runbook 24), and
emptied only on the components of a source that supplies it, so a field of the
same name that people keep elsewhere is left alone. A cloud tag named for a
portfolio or cost key is the sync's: removing the tag empties the field. To make
the sync own a field another tag fills, publish its `ATTRIBUTE_REGISTRY` entry.

**Rollback:** turn `feature.ardoq_readiness_audit.enabled` off and stop running
the operation. The evidence already written stays, and the route and the tool
go on serving the newest result until a newer one replaces it.

---

## Runbook 30: ServiceNow Hardware Asset Management, Software Asset Management and Vulnerability Response

**When to use:** to read one or more of the three ServiceNow products into the
sync ([ADR 0032](adr/0032-servicenow-ham-sam-and-vulnerability-response.md)). Each product
has its own flag and is licensed separately, so switch on only what the instance
has. With all three flags off no ServiceNow request differs from before, and
the use-case blueprint and readiness checks are the fourteen use cases' alone.

**Roll out in this order.** First run the canonical job on the new wheel
(Runbook 19): it adds the twelve asset, licence and vulnerability columns to
`canonical_entity` with `ALTER TABLE`, and creates `vw_it_asset_lifecycle_current`,
`vw_vr_exposure_current` and the two metric views. Then deploy the API and MCP
image, whose entity reads select the new columns. Then apply Terraform, which
shares the asset view with the canonical readers, grants
`vw_vr_exposure_current` to the exposure groups only
(`canonical_exposure_groups`, as for the exposure facts) and gives the Genie
spaces their metric views. If a reader of `mv_vr_exposure_posture` cannot query
it, add that reader's group to the exposure groups: whether a metric view needs
SELECT on its source view is not confirmed. The first canonical run rewrites every `canonical_entity`
row once, because each row's provenance gains the twelve attributes.

**Not confirmed by the platform.** The default table names, the opt-in table
names, the field names read from candidate lists, the two bounding queries,
`sysparm_no_count`, the words of a target status, a deferral request's state
and a contract's state, the currency field's stored value, the registry defaults against an Ardoq
workspace and the new statements on a Databricks SQL warehouse were written
from ServiceNow's public documentation and run only against recorded pages and
the test warehouse ([testing](testing.md#assumptions-and-how-to-settle-them)).
Confirm each in a non-production environment and record what you find as a
dated note on ADR 0032.

**A. Hardware Asset Management (`feature.servicenow_ham.enabled`).**
1. On the instance, confirm each table. A table the instance lacks fails the
   whole ServiceNow source for the run, and its workspace is left as it was.

   | Setting | Default | Parameter |
   |---|---|---|
   | `SERVICENOW_HAM_ASSET_TABLES` | `alm_hardware` | `hamAssetTables` |
   | `SERVICENOW_HAM_MODEL_TABLES` | `cmdb_hardware_product_model` | `hamModelTables` |
   | `SERVICENOW_HAM_LIFECYCLE_TABLES` | `cmdb_hardware_model_lifecycle` | `hamLifecycleTables` |
   | `SERVICENOW_HAM_CONTRACT_TABLES` | `ast_contract` | `hamContractTables` |
   | `SERVICENOW_HAM_CI_CLASSES` | `cmdb_ci_esx_server,cmdb_ci_rack,cmdb_ci_chassis_server` | `hamCiClasses` |
   | `SERVICENOW_HAM_CONTRACT_ASSET_TABLE` | none: no lease end date is read and no contract spend row is derived | `hamContractAssetTable` |

   The parameters sit under `sources.servicenow` (Runbook 00). A list holds at
   most 20 tables; set one to `none` to read none of it.
2. In the ServiceNow workspace, create the component types Hardware Product
   Model and Hardware Asset and the fields listed in the Ardoq use-case blueprint (Runbook 29). An asset that names a
   configuration item the run read is folded onto that item; only an asset that
   names none becomes a Hardware Asset component. An asset whose item is of a
   class the sync does not read (a laptop, a monitor) is counted in the log and
   not published. A lease end is the latest end of a lease contract that is
   neither a draft nor cancelled, and a contract is hardware spend only when
   the link table shows it to cover a hardware asset.
3. Turn the flag on in DEV and run a sync. Check that the log names no failed
   table and that servers carry `Serial_Number`, `Asset_Lifecycle_State` and
   `Lifecycle_Posture`. A serial number now joins a ServiceNow server to the
   Ansible record of the same machine under `EXACT_NATURAL_KEY`. Whatever the
   three flags say, this version maps `Serial_Number`, `FQDN`, `IP_Address`
   and `Lifecycle_Posture` by default: if the workspace already holds a field
   of one of those names that something else maintains, publish a registry
   entry for it before upgrading, or the sync will write and clear it. The VMware
   connector reads no serial number.

**B. Software Asset Management (`feature.servicenow_sam.enabled`).**
1. Confirm `SERVICENOW_SAM_MODEL_TABLES` (`cmdb_software_product_model`),
   `SERVICENOW_SAM_LIFECYCLE_TABLES` (`sam_sw_product_lifecycle`),
   `SERVICENOW_SAM_INSTALL_TABLE` (`cmdb_sam_sw_install`),
   `SERVICENOW_SAM_ENTITLEMENT_TABLES` (`alm_license`),
   `SERVICENOW_SAM_RESULT_TABLES` (`samp_product_result`),
   `SERVICENOW_SAM_RECLAMATION_TABLE` (`samp_sw_reclamation_candidate`) and
   `SERVICENOW_SAM_SAAS_TABLES` (`samp_sw_subscription`). Installs are read
   only where they name an item and a normalised product, a page at a time:
   the install, subscription and reclamation tables may hold up to 20,000
   pages of 1,000 rows before the source fails, where other tables may hold
   1,000. No licence key and no
   subscription user is requested.
2. To mark SaaS subscriptions to AI products that AI Control Tower does not
   hold, list the words in `SERVICENOW_SAM_AI_PRODUCT_KEYWORDS` (at most 50);
   with none, nothing is marked.
3. Name `SERVICENOW_ASSET_COST_CURRENCY` (a three-letter code) if entitlement or
   contract rows hold no currency: a derived cost row without one is left out
   and counted. While `SERVICENOW_TBM_COST_TABLE` is set, no derived spend row is
   staged; the true-up and reclamation rows are staged either way, one for each
   currency a product's amounts are in, and a product whose amounts are in
   several currencies shows no single `True_Up_Cost`. Derived rows that the
   newest ServiceNow cost batch no longer holds are deleted from the FinOps
   facts by the next canonical run.
4. Create the component types Software Entitlement and SaaS Subscription and
   the fields listed in the Ardoq use-case blueprint (Runbook 29), turn the flag on in DEV and run a sync.

**C. Vulnerability Response (`feature.servicenow_vr.enabled`).**
1. Confirm `SERVICENOW_VR_VIT_TABLES` (`sn_vul_vulnerable_item`). Only active
   items are read. Name the optional tables only once confirmed:
   `SERVICENOW_VR_TASK_TABLES`, `SERVICENOW_VR_APP_VIT_TABLES` (for example
   `sn_vul_app_vulnerable_item`) and `SERVICENOW_VR_EXCEPTION_TABLES`. `CLEAN` is stamped on configuration
   items only while a vulnerable item table is set, and on Business
   Applications only while an application vulnerable item table is. A deferral
   request counts only when granted, and the latest date wins.
2. Create the `VR_*` fields listed in the Ardoq use-case blueprint (Runbook 29) on the configuration item and Business
   Application types. Vulnerability Response creates no `Vulnerability`
   component: an item's CVE IDs join its node's known vulnerabilities, which the
   threat-intelligence enrichment looks up.
3. Grant `intel.read` to whoever should see exposure. Without it, the MCP tools
   withhold the `vr_*` attributes, and `GET /api/v1/data-quality-exceptions`
   leaves out `OVERDUE_CRITICAL_VULNERABILITY` and `EXPIRED_VULNERABILITY_DEFERRAL`
   and refuses a filter that names either with 403.
4. Turn the flag on in DEV and run a sync.

**D. Bound the enrichment.** With servers now carrying technologies and CVE
IDs, one enrichment looks up at most `THREAT_INTEL_MAX_TECHNOLOGIES` (default
50, at most 2000) technologies and `THREAT_INTEL_MAX_CVES` (default 200, at most
5000) CVE IDs, taken in turn across the tree's components; the rest is reported as
capped, in the log and under `capped` in the threat-intelligence evidence, and
what was found is still staged. What the limit left out is not in Ardoq or
the exposure facts: if a tree outgrows a limit, the `Vulnerability`
components of the CVE IDs that fall outside it are removed until the limit is
raised. Set them under `threatIntel.limits` in the
parameter file, and keep `GTI_REQUEST_BUDGET` in step: a warning at startup
says when the two limits exceed it. One tree stages at most 100,000 exposure
rows.

If ServiceNow fails, is held back or is excluded from a run while SAM or VR is
on, the cloud, VMware, Ansible and architecture trees are enriched as partial:
their exposure rows are not restaged and the log says that the software inputs
were missing. The next run with ServiceNow restores them.

**E. Readiness.** Name the products switched on in
`ardoq.readiness.servicenowProducts` (`ham`, `sam`, `vr`) so that
`--export-ardoq-blueprint` and `--audit-ardoq-readiness` add UC-15 or UC-16
(Runbook 29); the engine's audit follows the three flags. The same list takes
`exposure` for network exposure (ADR 0049), which adds UC-21, and `scorecard`
for the architecture scorecards (ADR 0050), which adds UC-22. Each field is
looked for only where its own product is on.

**F. Business architecture (`feature.servicenow_business_architecture.enabled`, ADR 0046).**
1. On the instance, confirm the capability table (`cmdb_ci_business_capability`)
   and find the tables that hold value streams and their stages, the columns
   that hold a capability's identifier, delivery model and executing entities,
   and the relationship type from a stage to a capability. Only the capability
   table is ServiceNow's own; the defaults of the rest are one instance's names.
2. Set what differs: `SERVICENOW_BA_VALUE_STREAM_TABLE`,
   `SERVICENOW_BA_STAGE_TABLE`, `SERVICENOW_BA_COLUMNS` (`field=column` pairs)
   and `SERVICENOW_BA_ENABLES_RELATIONSHIP`, or the `ba*` parameters of
   `sources.servicenow` in the bootstrap. Set a table to `none` where the
   instance has none.
3. Add `business` to `ardoq.readiness.servicenowProducts`, export the blueprint
   and create the component types Value Stream and Value Stream Stage, the
   fields, the three reports and the three viewpoints of UC-18 (Runbook 29).
4. Turn the flag on in DEV and run a sync. A warning that a business
   architecture table is "not on this instance" names a table to correct or to
   set to `none`; the source does not fail for it. A capability with no
   `Capability_Level` sits in a chain of parents that loops.

**Rollback:** turn the flag off. The next sync reads none of that product's
tables, and its components and fields are handled as for any source that stops
supplying them: the deletion breaker and orphan ownership apply unchanged. The
canonical columns stay, empty where no source supplies them.

The cost rows derived from HAM and SAM are removed by the canonical run only
when a later ServiceNow cost batch exists. With both products off and no
`SERVICENOW_TBM_COST_TABLE`, no batch follows, and the rows stay in
`fact_entity_finops_costs` and the FinOps views until the 400-day retention.
To remove them at once, run on the SQL warehouse, as a principal that may
write the Gold schema:

```sql
DELETE FROM <catalog>.<gold schema>.fact_entity_finops_costs
WHERE source_system = 'ServiceNow'
  AND (cost_record_id LIKE 'ham-%' OR cost_record_id LIKE 'sam-%');
```

## Runbook 31: Active Site, Region and Host Placement and Rotation Attestation

**When to use:** to record where each Business Application is active and to keep
signed proof that it moved between regions, datacenters, zones and ESXi hosts
([ADR 0033](adr/0033-active-site-and-host-rotation-attestation.md)).
With `feature.site_rotation_attestation.enabled` off no request, tree, blueprint,
readiness check or drift report differs from before; the two Gold ledgers and
their views exist and stay empty.

**Not confirmed by the platform.** The response fields each connector reads for
a state and a zone, the words vCenter and IBM ACE use for a state, the
`operational_status` choices, the rack and high-availability field names and the
six relationship type names of a ServiceNow instance, the identifier shapes
Discovery stores for hosts, clusters and datacenters, the ledger statements, the
three views and the metric view on a Databricks SQL warehouse (with their
`ROWS` window frame, `collect_set` and `slice`), the words each provider returns
for a transitional state, the identifier Cloud Control gives each
AWS type and whether a bucket is listed by every region, the volume layout and
grants when the canonical stage is a volume of its own, and the `UC-17`
fields and report in an Ardoq tenant were written from public documentation and
run only against recorded responses and the test warehouse
([testing](testing.md#assumptions-and-how-to-settle-them)). Confirm each in a
non-production environment and record what you find as a dated note on ADR 0033.
Whether 2,555 days meets the retention a firm is held to is for its compliance
function.

**Roll out in this order, whether or not the flag is on.** Run the canonical job
on the new wheel before you deploy the API and MCP image. The MCP tool
`get_entity` reads the five columns that job adds to `canonical_entity`, and
fails until it has run.

**A. Switch it on, in this order.**
1. Set the canonical evidence key (`CANONICAL_EVIDENCE_SIGNING_KEY`, Runbook 19).
   Without it neither ledger is written: Task 5 logs that it skipped them and
   audits `canonical.rotation.skipped` with `reason=unsigned`. Nothing is lost
   by setting the key later; the first batch after it is the baseline.
2. Run the canonical job on the new wheel (Runbook 19). It adds five columns to
   `canonical_entity` with `ALTER TABLE` (`active_state`, `hosting_site`,
   `hosting_unit`, `rotation_max_interval_days`, `rotation_min_soak_hours`),
   creates `fact_app_active_placement` and `fact_app_site_rotations`, the views
   `vw_fact_app_active_placement_current`, `vw_fact_app_site_rotations_current`
   and `vw_app_site_rotation_compliance`, and the metric view
   `mv_app_site_rotation_posture`. This first run rewrites every
   `canonical_entity` row once and opens one new version of every `dim_entity`
   row, because the row hash now covers the two declared rotation attributes;
   it leaves the placement attributes out, so they open no further versions.
3. Deploy the API and MCP image, then apply Terraform. It shares the three views
   with the canonical readers, grants the API principal `SELECT` on them and on
   the metric view, grants the sync principal `USE SCHEMA` on the Gold schema
   and `SELECT` on `vw_app_site_rotation_compliance` alone (the view its
   posture step reads), lists them for the Genie spaces and carries the four
   limits to the canonical job.
4. Set the limits where the defaults do not fit, under
   `databricks.canonical.rotation` in the parameter file (Runbook 00):

   | Setting | Default | Range | Parameter |
   |---|---|---|---|
   | `CANONICAL_ROTATION_RETENTION_DAYS` | 2555 | 365 to 3650 | `retentionDays` |
   | `CANONICAL_ROTATION_SLA_DAYS` | 365 | 30 to 730 | `slaDays` |
   | `CANONICAL_ROTATION_TIER1_SLA_DAYS` | 180 | 30 to 730 | `tier1SlaDays` |
   | `CANONICAL_ROTATION_MIN_SOAK_HOURS` | 4 | 0 to 720 | `minSoakHours` |

   A value outside its range stops the sync and the canonical job at startup,
   naming the setting.
5. If an application's alternate site is another AWS region, list it under
   `sources.aws.additionalRegions` (`AWS_ADDITIONAL_REGIONS`, at most ten). Each
   region is read in the same run under its own root `aws-<region>`, with the
   same credentials and resource types; a region whose read fails fails the AWS
   source for the run. A bucket that more than one region lists is read once,
   under the first that listed it; any other type is named within its region,
   so the same name in two regions is two resources. The setting does not
   depend on the flag: with it set, the AWS source sends the requests of each
   region and builds its root even while the flag is off.
6. In Ardoq, create the eight `UC-17` fields listed in the Ardoq use-case blueprint (Runbook 29) and the report "Workload
   Rotation Posture", and add `rotation` to
   `ardoq.readiness.servicenowProducts` so that `--export-ardoq-blueprint` and
   `--audit-ardoq-readiness` cover `UC-17` (Runbook 29). The list's name is
   historical: `rotation` is not a ServiceNow product.
7. Turn the flag on in DEV and run a sync, then the canonical job. Check that
   resources carry `Active_State`, and that the audit trail holds
   `canonical.rotation.recorded` with the `applications`, `rotations`,
   `envelopes`, `frozen` and `confirmed` of the batch. The first batch records
   placement and no rotation: there is nothing earlier to compare it with.
   A sync run reads the flag once, when it starts, so a change takes effect at
   the next run.

   Each placement row also holds the sources and sites that gave a state for
   the application's workloads, active or not. A site that no source of those
   workloads reported on in the earlier batch is not a move to it, and one that
   none reports on now is not a move from it. So connecting a new source,
   adding a region or a subscription, or a source failing for a batch, records
   no rotation: onboarding is a baseline, and a new region is reached, not
   moved to. A site no source reported on before is a destination only when
   every earlier site is seen to be left, and only through a workload that was
   not there under another source's name, so vCenter connected in the batch
   another workload fails over records only the failover, and a failover to
   such a site while another site's workloads change source, or leave unseen
   (deleted, or no longer listed), is not seen.
   Three limits follow. Compute that runs while it stands by is
   active, so a warm-standby switchover by routing alone is not seen. An
   application deleted and rebuilt at a site its sources never reported on
   records no rotation. A subscription added in a region the application
   already serves from can show a zone there that no source reached before as
   a zone rotation, because the reach of the sources is judged by site.

   A resource whose response held no state, or a state its connector does not
   know (a database during its backup, a machine while it starts), is
   `UNKNOWN`. It is counted in no placement, unless its own row in the batch
   before, the newest the ledger holds, was active: then it is placed where
   that row placed it (source, site, zone and host), for that batch only, with
   `active_state` `UNKNOWN` on its placement row, and is no move and confirms
   no soak. A second batch in a row that reads it `UNKNOWN` places it nowhere,
   nor does a batch after one that did not place it, nor one in which a merge
   joined another row to it there, of any state; a move it made meanwhile is told by the
   batch that next finds it active when the batch before that one held it, or
   held the application nowhere, and otherwise only as a site newly reached
   is told. A workload its source is synced and lists no more is read the
   same way: `UNKNOWN`, placed for one batch, confirming no soak, so the soak
   of a rotation only it kept active stays open at its last figure. "Its
   source" is the source of its state: a record of another source does not
   keep it read. A cloud workload whose source lists it no more while its
   CMDB item, with no location, still reads it active stays at its last
   site under the source of its last row, and confirms a soak there, until a source
   gives it a site or another state. A move it makes meanwhile is recorded
   when that source lists it again; a location given to the CMDB item
   instead reads as a change of source and records none. A cloud workload read `UNKNOWN` outranks
   a CMDB item read `ACTIVE` for the same merged entity, so after that one
   batch it is not placed until a source reads it again. Only availability zones of a cloud and VMware clusters are zones,
   decided by the source of the unit, so a machine of Ansible or IBM ACE, or a
   CMDB item's rack, added or replaced at a site, or a rack changed on a cloud
   workload, is no move. A workload counts as active in both batches only as
   the same source read it, so a change of the source that reads it is no
   move: two entities placed at different sites that a merge finds to be one
   workload, whichever survives, a CMDB item bound to its cloud instance,
   vCenter connected, or vCenter no longer listing a machine whose CMDB item
   still reads it active. A move that another source reads in the batch of
   the change is not recorded; a move the same source reads is, merge or not.
   Each placement row keeps the entity it was written for, and a batch
   finished again after a merge keeps the move it recorded and writes the
   application no other, whatever it finds now; the soaks follow that move. An IBM ACE
   integration server's site is its endpoint's host, so a changed endpoint URL
   reads as a `DATACENTER_SWITCHOVER`, and so does a site renamed in its
   source: a ServiceNow location, a vCenter datacenter or an Ansible `site`
   variable. A ranking of `CANONICAL_SURVIVORSHIP_REGISTRY` that gives
   `hosting_site` other sources than `active_state` hides a change of the
   site's source alone. A site, zone or host name that is an IP address is
   dropped; a vCenter host named by its address is named by its ID. An
   application none of whose workloads reports a state has no placement row and
   no row in the compliance view, which names the first 20 sites and hosts of
   an application.

**B. Record a switchover shorter than the schedule.** The sync runs every six
hours, and a move is seen only by a run. To record an exercise that begins and
ends between two scheduled runs:

1. After cutover, start a run of the affected sources, with `sync.operate`:
   ```bash
   curl -sS -X POST "$API/api/v1/sync-runs" \
     -H "Authorization: Bearer $TOKEN" -H "Idempotency-Key: cutover-$(date -u +%Y%m%dT%H%M)" \
     -H "Content-Type: application/json" \
     -d '{"source_ids": ["azure", "servicenow"], "reason": "Cutover"}'
   ```
2. Let the canonical job finish for that run before the next step. Placement is
   read from the entities as they are when Task 5 runs, so only the newest batch
   can be placed; a batch reconciled after a later one is left as it was and
   audited as `canonical.rotation.skipped` with `reason=late`. One already
   placed that is reconciled again after a later one finishes its moves and
   soaks only: the retention and the re-pointing are the newest batch's.
3. Just before failback, start a second run the same way and let the canonical
   job finish. It moves the rotation's `last_confirmed_at` to that run's time.
4. After failback, the next run, scheduled or started, freezes the first
   rotation's soak and records the failback as a rotation of its own.

The soak is the time between the run that first saw the move and the last run
in which a workload of known state kept its destination active. A run in which the
application ran nowhere neither confirms nor ends it, so a soak can span such
a run; `soak_batch_count` and the placement ledger show the runs it spans. A
drain of another site, zone or host leaves it running while its destination is
still active. A switchover with no run between cutover and failback is not
seen, and no row is invented for it.

A staged switchover, the destination brought up by one run and the origin
drained by the next, is one rotation. A drain found by any later run, as when
an active-active application is isolated to one site, is a rotation of its
own, and so is the restoration: two runs in a row cannot tell an isolation
right after a restoration from the end of that restoration.

**C. Read the proof.** With `sync.read`:

- `GET /api/v1/site-rotations?dog_tag_apm[eq]=APM00142` lists the application's
  moves, newest first, each with `soak_duration_hours`, `soak_met`, `soak_open`,
  `evidence_id` and `evidence_sha256`.
- `GET /api/v1/site-rotation-compliance?dog_tag_apm[eq]=APM00142` gives its
  active sites, its last rotation and its status.
- `GET /api/v1/evidence/{evidence_id}/content` returns the signed envelope that
  holds the move, exactly as stored. `sync.read` reads envelopes of category
  `site_rotation` by ID and no other, and the read itself asks only for that
  category; the list of evidence still needs `intel.read`.
- The MCP tools `list_app_site_rotations` and `get_app_site_rotation_compliance`
  read the same views.

**D. Verify an envelope offline.** The API checks a digest and never a
signature. In a trusted environment, load the canonical evidence key into an
environment variable from your secret store (don't type it on a command line)
and run:

```python
import json, os, sys
from ardoq_sync.store.evidence import verify_envelope

with open(sys.argv[1], encoding="utf-8") as handle:
    envelope = json.load(handle)
content = verify_envelope(
    envelope, signing_key=os.environ["EVIDENCE_KEY"], expected_category="site_rotation"
)
print(len(content["rotations"]), "rotations,", len(content["soak_confirmations"]), "final soaks")
```

A digest or signature that does not match raises `EvidenceError`. Compare the
envelope's `sha256` with the `evidence_sha256` of the ledger row, and the row's
`rotation_id`, sites and times with the entry of that ID under `rotations`. A
frozen soak is under `soak_confirmations` of the envelope the row names in
`soak_evidence_id`. `v_evidence_site_rotations` in the read model gives the same
entries as rows. For retention that an administrator cannot shorten, apply an
immutability (WORM) policy to the storage behind the evidence directory
(Runbook 9, step 3) for at least `CANONICAL_ROTATION_RETENTION_DAYS`.

**E. Declare the obligation in the model (optional).** A schema v2 element, or a
CALM `ardoq-sync/governance` decorator, may declare:

```json
"rotation": {
  "rotationGranularity": "region",
  "maxRotationIntervalDays": 180,
  "minSoakHours": 8,
  "rotationTargets": ["prod-eastus2", "prod-westus2"]
}
```

The interval and the soak then apply to that application in place of the
settings. To make the declaration mandatory, add a rule of kind
`workload-rotation` to the policy file and name the tiers it applies to
(Runbook 13); with no tiers it checks nothing. A waiver is a time-boxed
`policyExceptions` entry, and the pull request that adds one carries a
`Policy change:` line.

**F. Findings.** `vw_data_quality_exceptions` and
`GET /api/v1/data-quality-exceptions` report, for an application of tier 1 or 2
or with a declared interval: `OVERDUE_APP_SITE_ROTATION` (no site rotation
within its interval), `OVERDUE_ESXI_HOST_ROTATION` (an active ESXi-hosted
workload and no move of any kind within its interval) and, for any rotation,
`UNCONFIRMED_SHORT_SOAK_ROTATION` (a soak frozen below its minimum). All three
are read with `sync.read`.

**If it fails:** `canonical.rotation.skipped` with `reason=unsigned` means the
key or the evidence store is missing. A Task 5 failure at stage `rotation`
leaves what was written, the batch's placement before anything else;
reconciling the batch again (Runbook 19, C) writes the rest and no row twice.
If a later batch runs first, it finishes every batch placed since the last one
Task 5 finished, oldest first and each as of its own placement, before it
compares itself, so a failback in any of them is recorded and none twice. The
audit trail then holds `canonical.rotation.recorded` for each run ID. Only a
batch whose very first write, its placement, failed, and that a later batch
overtook, is lost: the later batch is compared with the one before it, and a
move between them is dated to the later batch. While a stage after `rotation`
keeps failing, the batches it leaves unlogged are finished again by every run,
which finds their rows recorded and writes nothing more but sends more
statements with each; fix the failing stage. An envelope the failed attempt
wrote stays: the rows name the envelope of the attempt that wrote them, and
`v_evidence_site_rotations` can list a rotation under both. The envelope a
row names is the one that records it. With
`CANONICAL_STAGE_PATH` set, the canonical job writes its envelopes on the
stage, and the sync's read model lists them from there when the stage is a
directory the sync identity can open; it never creates it. If
`v_evidence_site_rotations` stays empty, check the sync identity can read the
stage's `evidence` directory; a stage that exists but cannot be used is logged
as `The canonical stage is not listed for evidence`, and the sync's own
evidence is published as before. Each volume is listed from the newest
envelope published of its own categories, less a day, so once the stage can
be listed again the next sync publishes the envelopes written on it meanwhile. Application components whose five rotation fields did
not change, with a logged `The rotation compliance view could not be read`,
mean the sync's warehouse identity lacks `SELECT` on
`vw_app_site_rotation_compliance`; Ardoq keeps the values it holds.

**Rollback:** turn the flag off. The next sync sends the requests and builds the
trees it did before (apart from `AWS_ADDITIONAL_REGIONS`, step 5), and a
declared `rotation` block no longer reaches the tree. The eight rotation fields
are then none of the sync's defaults, so it neither writes nor empties them and
Ardoq keeps their last values; a published `ATTRIBUTE_REGISTRY` entry for one
is still the sync's to write. The ledger rows and the envelopes stay. The
canonical job places nothing while no source gives a state, and no rotation,
freeze or envelope comes of the flag being off, a source failing, or the flag
being turned on again. It goes on removing
rows past the retention setting, keeping, for each application that still has
a placement within it, its first placement, newest rotation, newest site
rotation, each site rotation whose soak is longer than every later one and
every rotation whose soak may still grow, which is what the compliance view
reads. An application with no placement within the retention before the batch
is removed whole.

---

## Runbook 32: Serve the API from Lakebase Postgres

**When to use:** to have the control-plane API and the read-only MCP server read
a copy of their views in Lakebase Postgres, and the SQL warehouse only when the
copy cannot be vouched for
([ADR 0057](adr/0057-serve-the-api-from-a-lakebase-copy.md)). With
`lakebase_serving_enabled` and `api_serving_store` left at their defaults
nothing is provisioned, connected to or loaded. The review pack of an
application
([ADR 0078](adr/0078-give-a-reviewer-one-pack-for-an-application.md))
is the one read the copy never answers: a pack is read from the SQL warehouse whatever the
serving store. A 404 `review-not-written` means that the curated data holds the
application and no Task 5 has written its review since it was loaded: let Task 5
of the canonical job succeed (Runbook 19, C) and ask again. A pack the views do
not answer within `ARDOQ_API_REVIEW_PACK_SECONDS` (60 by default) is a 504
`review-pack-timed-out`; with a warehouse that was stopped, ask again once it
has started, or raise the Terraform variable `review_pack_seconds`. A pack is
one statement for each section it reads while the application has at most a
hundred design elements, resources and risks, and up to 63 for a larger one,
four at a time.

**Not confirmed by the platform.** The reads were compared with the warehouse
on an Azure test workspace as a signed-in user, and again on 2026-12-28 through
the API's own image on AKS, signed in as its workload identity, with the copy
made by `lakebase.tf`. The Terraform of the API's deployment (the egress port
and the pod's `SSL_CERT_FILE` with it) and the refresh as the last task of the
two jobs were not run
([testing](testing.md#assumptions-and-how-to-settle-them)). Settle each in a
non-production environment with step A, and record what you find as a dated
note on ADR 0057.

**Before you start.**
- The workspace offers Lakebase Postgres (Autoscaling) in its region.
- The sync job has run at least once on this release and, where the canonical
  model is on, the canonical job too. A synced table is created from a view
  that exists, and two views gained the column their copy is keyed on
  (`check_position` on `v_evidence_ardoq_readiness`, `quarantine_summary_id` on
  `vw_data_quality_quarantine_summary`); a view that is missing, or one of
  those two as an older release left it, fails the apply. Where the views are
  masked (Runbook 34) each copy is made from the view's table of masked rows,
  `<view>__masked`, which the same runs write.
- None of the seventeen views in `src/ardoq_sync/api/serving_tables.json`
  carries a Unity Catalog row filter or column mask. Neither carries to the
  copy, so a view that gains one must leave that file first. The six views only
  the MCP tools read are copied only while `api_expose_mcp` is on, so without
  it eleven are. `ardoq-sync-mcp` run by itself with the store at `lakebase`
  looks for all seventeen, and reads the warehouse
  (`copy-state-unavailable` in its log) where the six are not copied.
- `api_egress_cidrs` covers the addresses of the Lakebase endpoint. Port 5432
  is added to the API's egress policy by step A.4; a range that leaves the
  endpoint out refuses every connection, and the warehouse answers every read
  with `lakebase-statement-failed`.
- The API's image holds the operating system's certificate authorities, as the
  image this repository builds does. Without a file of them the API set to
  `lakebase` refuses to start and names `SSL_CERT_FILE`.
- The identity Terraform runs as may create a Lakebase project, a schema in
  the catalog and a pipeline, and holds `SELECT` on the views. That identity
  owns the synced tables in Postgres, and step A.3 is run as it.

**A. Switch it on, in this order.**
1. Deploy the API image built with the `api` extra, which now holds `psycopg`
   and `psycopg-pool` 3.3 or later. An older image set to `lakebase` refuses to
   start and names the missing driver.
2. Set `lakebase_serving_enabled = true` and apply Terraform with
   `terraform apply -parallelism=1`, leaving `api_serving_store` at
   `warehouse`. Without it the workspace refuses tables that join the pipeline
   at the same moment (`Pipeline settings were modified concurrently.`); apply
   again if that happens. It takes the same for any later apply that adds
   tables. It creates the project (password login
   off) and its endpoint, the schema `lakebase_synced_schema` (default
   `ardoq_serving`), one snapshot synced table for each view on one shared
   pipeline, the refresh job, that job as the last task of the sync job and of
   the canonical job (it runs whether or not the tasks before it succeeded),
   the Postgres role of the API's service principal, and that principal's
   `USE_SCHEMA` on the schema, `SELECT` on each copied table and `CAN_VIEW` on
   the pipeline. Then run the job `<name>-lakebase-refresh` once and wait for
   it: a table that was added is offline until the pipeline has run.

   | Variable | Default | Controls |
   |---|---|---|
   | `lakebase_min_compute_units`, `lakebase_max_compute_units` | 0.5, 2 | The size the endpoint scales between |
   | `lakebase_suspend_after_seconds` | 300 | Idle time before the endpoint scales to zero (60 to 604800) |
   | `lakebase_max_age_seconds` | 93600 | The age beyond which the warehouse answers (60 to 2592000) |
   | `lakebase_database` | `databricks_postgres` | The Postgres database that holds the copy |

3. Grant the API's role its reads. Terraform writes the statements, one
   `GRANT SELECT` for each copied table by name:

   ```bash
   terraform output -raw lakebase_role_grants
   ```

   ```sql
   GRANT USAGE ON SCHEMA "ardoq_serving" TO "<api-application-id>";
   GRANT SELECT ON "ardoq_serving"."v_sources" TO "<api-application-id>";
   -- ... one line for each copied table
   ```

   Connect to the endpoint as the identity that applied Terraform, with a
   credential from
   `databricks postgres generate-database-credential <lakebase_endpoint>`, and
   run them as they are. Grant nothing else: no `SELECT ON ALL TABLES`, no
   default privilege and no membership of another role. The API refuses a role
   that could write or create, itself or through a role it belongs to. Run the
   output again after a change that adds a table, `api_expose_mcp` turned on
   among them; while a table lacks its grant the warehouse answers every read,
   with `role-cannot-read`. The grants were seen to hold across a refresh.
4. Set `api_serving_store = "lakebase"` and apply. The pod gains
   `ARDOQ_API_SERVING_STORE`, the endpoint's host and name, the database, the
   role, the schema, the maximum age and `SSL_CERT_FILE` (the file of
   certificate authorities the Postgres connection trusts), and no credential.
   The API's egress policy gains port 5432.
5. Check with a `sync.read` token:

   ```
   GET /api/v1/serving-status
   ```

   `store` is `lakebase`, `as_of` is when the oldest table last read its source
   and `reason` is absent. For the first seconds after a start the answer is
   `warehouse` with `copy-state-unavailable`, until the copy's state has been
   read once; ask again. After a pause of more than 90 seconds the answer, like
   the first read, takes up to three seconds while the state is read anew. The API's log says
   `Reads are served from the Lakebase copy.` once.

**B. Read the state.** `configured_store` is what the setting asks for and
`store` is what answers now. When they differ, `reason` says why:

| `reason` | Meaning | What to do |
|---|---|---|
| `copy-state-unavailable` | The state has not been read yet since the start; or the workspace gave no database credential or did not report the state of the synced tables; or Postgres could not be asked what the role may do; or the last reading is more than 90 seconds old and the new one did not come within three seconds | Wait a few seconds and ask again. Then read the API's log line `The Lakebase copy's state is unknown`. For the workspace: check the API principal holds `USE_SCHEMA` on the copy's schema and `SELECT` on each synced table in Unity Catalog, and `CAN_VIEW` on the pipeline that refreshes them, without which the workspace answers 403 (step A.2), and that the endpoint exists. For Postgres: check the role exists and the egress policy lets port 5432 through |
| `table-not-online` | A synced table is being created, is failed or is offline, or is in a state this release does not know | Open the pipeline of the refresh job; run the job again. The workspace was seen to report a table offline for half a minute after a refresh; that clears by itself |
| `table-updating` | A refresh is under way: its tables are replaced one after another, so until it ends they are of different moments | Nothing; it ends with the refresh, about two minutes |
| `table-never-synced` | A synced table has no finished sync | Run the refresh job |
| `copy-too-old` | The oldest table last read its source longer ago than the maximum age | Find why the refresh stopped: the last task of the sync and canonical jobs |
| `role-cannot-read` | The role the API connects as may not use the copy's schema, or a served table is missing from it or not granted to the role. The reading counts them, and a read Postgres refuses for a privilege, a table or a schema that is missing says so at once | Read the log line `The Lakebase role may read N of the M served tables`; run the output of step A.3 again, as the tables' owner. If a table is missing, apply Terraform and run the refresh job. The state is read again within 15 seconds of the next read |
| `role-can-write` | The role the API connects as, or a role it is a member of, could change a table of the schema, create in the schema or the database, or is a superuser, may create roles or bypasses row security | Revoke what was granted beyond step A.3, and any membership |
| `lakebase-statement-failed` | A statement found no credential held or no connection, or lost its connection; or three statements were stopped at their 15 second limit within a minute. The warehouse answers for 30 seconds and then until the copy's state has been read again | Read the API's log line for the cause; check the egress policy (port 5432, `api_egress_cidrs`), and for time limits the size of the endpoint. The copy is tried again by itself |

The state is read when a read arrives and the last reading is a minute old,
behind that read, and a state that said no after 15 seconds; so a change shows
within that of the next read. Nothing reads it while no read arrives, which
leaves an idle endpoint to scale to zero. No read waits for the state, but the
first after a pause of more than 90 seconds, which waits up to three seconds
and is answered by the copy if it is still sound. While the warehouse answers,
every read is correct and as fresh as the views; only the latency differs. A
single statement stopped at its time limit, and one Lakebase refuses for what
it is, as for a value Postgres cannot hold, is logged (`Lakebase statement
failed`, `Lakebase statement refused`) and answered by the warehouse without a
change of state.

**C. Refresh by hand.** Run the job `<name>-lakebase-refresh` (output
`lakebase_refresh_job_id`). It copies every table and took about two minutes
for seventeen tables on the test workspace. One refresh runs at a time; a
second waits.

**Troubleshooting.** A sync or canonical run that fails only at
`lakebase_refresh` did its own work; the copy was not refreshed, and the API
keeps serving it until it passes the maximum age. A refresh that fails on a
duplicate key means a view returned two rows with one key in
`serving_tables.json`, and one that fails on a missing column means the view
was last created by a release before the key columns were added: run the job
that owns it. A row whose key column is null is left out of the copy; no key
in the file can be null. A sign-in that Postgres refuses means the
role in `ARDOQ_API_LAKEBASE_ROLE` is not the identity the credential was
minted for, or that the role was not created (step A.2).

**Rollback.**
1. Set `api_serving_store = "warehouse"` and apply; the API reads the warehouse
   as before and opens no connection. The copy, its refresh and the role's
   grants stay as they are.
2. If the copy is to stay and the API is not to read it again, take the grants
   of step A.3 back, connected as the tables' owner:

   ```sql
   REVOKE SELECT ON ALL TABLES IN SCHEMA "ardoq_serving" FROM "<api-application-id>";
   REVOKE USAGE ON SCHEMA "ardoq_serving" FROM "<api-application-id>";
   ```

3. To remove the copy as well, run the two statements of step 2 first, then set
   `lakebase_serving_enabled = false` and apply, which removes the last task of
   the two jobs, the synced tables, the role, the endpoint and the project, and
   with the project its database and everything in it. The revoke comes first
   because Postgres does not drop a role that still holds a privilege; whether
   the workspace removes the role regardless was not tried.

**Turning the MCP endpoint off** (`api_expose_mcp = false`) while the copy stays
deletes the six synced tables only the tools read. Deleting a synced table
dropped its Postgres table, and with it the grants on it, on the test
workspace; one page of Databricks' documentation says so and another says the
Postgres table stays and must be dropped by hand. Check after the apply, as the
tables' owner, and drop what is left:

```sql
SELECT tablename FROM pg_tables WHERE schemaname = 'ardoq_serving' ORDER BY 1;
-- for each table that is no longer in the output of step A.3:
REVOKE ALL ON "ardoq_serving"."<table>" FROM "<api-application-id>";
DROP TABLE "ardoq_serving"."<table>";
```

A table left behind is not read by the API, which names only the tables it
serves, but the role could still read it and it is billed as storage.

---

## Runbook 33: Normalise Vendor and Product Names with Entrio

**When to use:** to give each ServiceNow business application and technology
product one clean vendor and product name, to show which applications the
organisation built itself, and to hand the corrected names back to ServiceNow
([ADR 0059](adr/0059-entrio-name-normalisation-and-vendor-enrichment.md)).
With the three flags off no request, tree, blueprint, readiness check or file
differs from before; the four Gold views exist and are empty.

**Not confirmed by the platform.** No Entrio tenant has answered this code.
The host, the sign-in, the clean-names, map-IDs, company, alerts and versions
calls and their fields are taken from Entrio's published API reference; the layout of
the file Entrio accepts for upload is not published, so the columns below are
the platform's own and Entrio may ask for others. The Import Set API is
ServiceNow's documented one; the staging table, its transform map and the six
`u_` fields are the instance's to create. The discovery model table of
Software Asset Management was read on no instance: the developer instance
holds no discovery model. The table in `docs/testing.md` lists
each of these with how it stands.

1. Check the portfolio. With the canonical model on, read
   `vw_entrio_portfolio` in the Gold schema: one row for each distinct vendor,
   each product, each application and each discovered software title, with `sourcing` saying `In-House` for an
   application whose `application_type` is Homegrown. This is all that can
   leave. Grant the sync's identity `SELECT` on the view (Terraform does).
2. Turn on `feature.entrio_name_normalisation.enabled`. Every application and
   product now carries `Application_Sourcing`, `Name_Match_Status` (`Not sent`
   until step 3) and the other name fields, in Ardoq and in
   `vw_name_normalisation`.
3. Set `ENTRIO_PORTFOLIO_TRANSPORT=file`. To hold a kind back, set
   `ENTRIO_NAMES_SENT` to the kinds that may leave; a vendor's name leaves
   only while a kind of record that names it does, so without `application`
   the vendor of nothing but applications stays. At the end of the next run
   the engine store holds `entrio_portfolio/portfolio-<hash>.csv` and
   `portfolio-<hash>.manifest.json`; the same portfolio writes the same file
   once. The columns are `originalID`, `originalName` (the vendor),
   `originalProductName`, `version`, `kind` and `sourcing`; `originalID` is an
   opaque key, never a ServiceNow `sys_id`. Check the manifest's row count and
   SHA-256, then upload the CSV file to Entrio by hand. The records say `Sent`.
4. When Entrio has processed the file, set `ENTRIO_ANSWERS=api`. Until then
   no request of any kind goes to Entrio: the Entrio source builds no
   connector, so the catalogue and the alerts wait for the same setting. No
   name of a source tree's root is sent to Entrio under any setting: a root
   is renamed only when the names already held say it is a vendor's, and
   only while `vendor` is in `ENTRIO_NAMES_SENT`. The next run
   signs in with `ENTRIO_API_KEY`, reads the cleaned names of the tenant's
   catalogue, asks Entrio's identifier for at most 2,000 of them a run, 50 at
   a time, and keeps both in the engine store; the run after stamps them. A
   record Entrio has no name for says `No match`, which is not an error: an
   in-house application is expected to. The same run reads the release,
   end-of-support and end-of-life dates Entrio states for the versions of the
   portfolio. A technology product then carries `Entrio_End_Of_Life_Date` and
   its fellows; where ServiceNow states no date Entrio's fills it and
   `End_Of_Life_Date_Source` says `Entrio`, and where both state one
   ServiceNow's stands and `Lifecycle_Date_Comparison` says `Agree` or
   `Differ`.

   An answer Entrio has not confirmed for 90 days says `Stale`: it keeps its
   names and plans no correction until Entrio is read again. `Name_Answered_On`
   says when an answer was last confirmed, and
   `Previous_Normalised_Vendor_Name` and `Previous_Normalised_Product_Name`
   what it said before it last changed; the engine store keeps the last five
   changes of a name for two years.

   Two records whose names are longer than 256 characters and are the same
   text once each is cut there say `Not reported`, with `Ambiguous: the name
   as sent is also the name of another record` in `Name_Match_Reason`. What
   Entrio says of that text is given to neither and no correction is planned
   or sent for them; a warning and the audit event `entrio.names.ambiguous`
   count them. An override written for that text is not applied to either
   record: nothing says which of the two it was written for. To override
   one of them, write the entry under the first 256 characters of its name
   as ServiceNow holds it, on one line: where the two names differ within
   those, the entry names that record alone, it is applied to it and, with
   the write-back applying, sent for it alone, and the audit event
   `entrio.names.overridden` counts it. Nothing Entrio says comes with it.
   In one sentence: an entry under the text both names are cut to applies
   to neither record, and an entry under the first 256 characters of one
   record's name applies to that record. A `vendor` entry follows the same
   rule for the vendor's name: under the first 256 characters of one
   vendor's name it names that vendor on its guarded records, which still
   say `Not reported` until an entry for their own pair of names is
   written; under a text two vendors' names are cut to it names neither.
   Two names that differ only beyond character 256 cannot be overridden
   apart: change one of them in ServiceNow. An entry whose names are the
   whole name of a record is that record's: a longer name that begins
   with the same 256 characters does not take it, and
   `entrio.names.override_withheld` counts such records. A tree's root
   named as a vendor follows the same rule and is not counted.
   Where the names are alike in their first 256 characters, change one of
   the two names in ServiceNow so that they differ within their first 256
   characters, in whole words; from the next run each name has its own
   answer and takes an override written for it. Where one of the two
   records is removed instead, the one left says `Sent` or `Not sent` for
   one run and has Entrio's answer to its own name from the next: no answer
   is kept for the shared text meanwhile (ADR 0068).
5. To correct a name Entrio gets wrong or leaves out, add it to the file
   `ENTRIO_NAME_OVERRIDES_PATH` names:

   ```json
   {"overrides": [{"kind": "application", "vendor": "Atlassian", "product": "JIRA",
     "normalisedVendor": "Atlassian", "normalisedProduct": "Jira Software",
     "reason": "Entrio names the family, not the product"}]}
   ```

   An override wins over Entrio and needs no answer from it.
6. For the vendors, turn on `feature.entrio_vendor_profile.enabled`. Each
   matched vendor's profile and its alerts of the last 30 days are read (in
   windows of five days), at most 500 vendors a run, those never read first
   and then those read longest ago, so a larger estate is read over several
   runs and loses nothing meanwhile, and a `CMDB Vendor` is published beside the records
   it supplies. `vw_vendor_concentration` counts them. The vendor also carries
   how its solutions are hosted, on which public clouds and where Entrio's
   taxonomy places them, and an application or product that is one of those
   solutions carries its own `Product_Hosting_Model`, `Product_Cloud_Providers`,
   `Product_Categories` and `Product_Taxonomy`.
7. To hand the names back, create in ServiceNow an import set staging table
   with the columns `u_target_table`, `u_target_sys_id` and the six `u_`
   fields of `servicenow_name_fields.json` (four for the names, two for
   Entrio's end-of-support and end-of-life dates), and a transform map that writes
   them to the target record. Turn on
   `feature.servicenow_name_write_back.enabled`: with
   `SERVICENOW_WRITE_BACK_MODE=dry_run` each correction is listed in
   `vw_name_corrections` and the report `Name Corrections Pending`, and
   nothing is sent. Set `SERVICENOW_WRITE_BACK_STAGING_TABLE` and the mode to
   `apply` to send them, at most 200 requests a run and only in a run that
   read ServiceNow whole. `Name_Correction` says `Written` once the record's
   own fields hold the names. `Name_Correction_Runs` counts the runs a
   correction has waited.

   The same values are sent to a record once ServiceNow has answered for
   them, and what was sent is kept in the engine store
   (`servicenow_name_corrections_sent`) after each request. A record whose
   fields do not hold them says `Not held`: the instance took the row and
   its transform map did not write it, or someone emptied the fields since,
   and they are not filled again. One whose row ServiceNow did not take says
   `Refused`: any row of the answer with a status other than `updated`
   (`inserted` means the transform made a new record, which it must never
   do; check its coalesce field), an empty answer, or an HTTP 4xx other than
   401, 408 and 429 for that one request. `Name_Correction_Reason` says why,
   and neither is sent again until its values change. The reports
   `Name Corrections Refused` and `Name Corrections Not Held` list them.

   An account ServiceNow refuses is not a refused record. A 401 or 403 on a
   run's first request, or the same 4xx status three times in a row, ends
   that run's sending with the warning `ServiceNow refuses the account that
   sends the corrected names` and the audit event
   `servicenow.write_back.account_refused`; the records stay `Pending`,
   nothing is remembered as refused, and once the account's role on the
   staging table is mended the next run sends them with nothing else to do.

   **To have corrections sent again**, after mending the transform map or a
   field someone emptied, make one run with the mode at
   `dry_run`: it forgets everything that was sent, and the next `apply` run
   sends every correction that is still due, at most 200 a run.

   A value is checked before it is planned. One that starts with `=`, `+`,
   `-` or `@`, holds `<` or `>`, or holds a control or Unicode format
   character, and an Entrio ID that is not an identifier, is not sent:
   `Name_Correction` says `None`, `Name_Correction_Reason` names the field,
   and a warning names the record. Set the name in the override file if it
   is a true one. Only a record read from the application or
   product table is corrected; a product Software Asset Management added
   from a software model is named and left alone. Nothing is corrected from
   a `Stale` answer, from dates read more than 90 days ago, or while
   `Name_Match_Candidates` is over 1 and no override chooses.
8. For discovered software, have `feature.servicenow_sam.enabled` on as well.
   The ServiceNow source then reads Software Asset Management's discovery
   models (the table and columns of `servicenow_name_fields.json`; change them
   there if the instance names them otherwise) and publishes one
   `Discovered Software` for each publisher and product, with
   `SAM_Normalisation` saying how far SAM has normalised it. Its names go to
   Entrio under the kind `discovery`; leave `discovery` out of
   `ENTRIO_NAMES_SENT` to hold them back. At most 100,000 models are read and
   2,000 titles kept, the unnormalised first. Nothing is ever written to a
   discovery model.
9. Read the findings. The data quality exceptions (`vw_data_quality_exceptions`,
   and `GET /api/v1/data-quality-exceptions`) list `UNRESOLVED_NAME` (a bought product or
   application Entrio has no name for), `AMBIGUOUS_NAME` (Entrio holds more
   than one answer; set the one to use in the override file),
   `VENDOR_NAME_MISMATCH` (an override and Entrio, or Entrio and SAM, name the
   vendor differently) and `OVERDUE_NAME_CORRECTION` (a correction, pending,
   refused or not held, that has waited more than three runs).

**If it goes wrong.** A logged `A step of the name normalisation did not
finish` with a permission or missing-view error means the sync's warehouse
identity lacks `SELECT` on `vw_entrio_portfolio`, or the canonical job has not
run; no file is written and the run goes on. A failed Entrio call
is logged with its status and never with the key; what was known is kept. A
correction ServiceNow refuses is logged and says `Refused` with the reason;
a request ServiceNow gives no answer for (no response, a 5xx, 401, 408 or
429) leaves its record `Pending` for the next run, and three of them in a
row end that run's sending. A logged `Entrio answered with no cleaned name where
names were matched before` or `The portfolio view holds no name` means an
empty answer was not believed: what was known stands, and the cause is on
Entrio's side or in the canonical job. A logged `The portfolio holds more
than 200000 rows` means nothing was exported or asked; narrow
`ENTRIO_NAMES_SENT`. An answer of
Entrio larger than 64 MiB or 200,000 rows is not read in part: for the cleaned
names the engine asks instead for 2,000 names a run, those confirmed longest
ago first, so a large portfolio is refreshed over several runs; the audit
event `entrio.names.refreshed` says how many were asked. A logged `The
discovery models could not be read` means the engine's account cannot read the table or
the instance has none; the titles are not reported in that run and nothing
else changes.

**Rollback:** turn the flags off, or set the transport and the answers back to
`none`; with the answers at `none` nothing at all is asked of Entrio. The fields are then none of the sync's defaults, so it neither writes
nor empties them and Ardoq keeps their last values. Files already written stay
in the engine store until removed; nothing was sent that the file does not
show. Names already written to ServiceNow stay there.

---

## Runbook 34: Mask the Development and Test Environments

**When:** DEV or QA must not hold the names, addresses, identifiers and costs
of the estate, and dashboards are still to be built there
([ADR 0061](adr/0061-mask-sensitive-data-in-dev-and-qa.md)). The configuration
guide's section on environment masking says what is masked and how.

**What is supported.** A deployment that pushes to DEV or to QA alone, which is
the usual shape (one deployment for each environment), and one that pushes to
several environments at once. UAT (3) and production (4) are never masked. An
environment of any other priority is masked when the feature is on.

**Number the tenant.** An environment is DEV or QA by its number and by
nothing else. A deployment of one DEV tenant names it `ARDOQ_BASE_URL_1` and
`ARDOQ_API_TOKEN_1`, one of a QA tenant `ARDOQ_BASE_URL_2` and
`ARDOQ_API_TOKEN_2`. The unnumbered `ARDOQ_BASE_URL` and `ARDOQ_API_TOKEN` are
priority 4, production, and are never masked: with the feature on and no
environment it can mask, the run is refused and `masking.environment.refused`
is audited with `no_maskable_environment`. So the flag is turned on in the
DEV or QA deployment only, never in one that pushes to UAT and production
alone. The bootstrap builds a deployment that has a production tenant, from
which it reads the workspaces and the types; for a lower environment alone it
says so and names the numbered settings, and the named values of such a
deployment are set by hand.

1. **Name where the key is kept.** In the bootstrap's parameter file, set
   `governance.maskingKey.keyVaultSecretId` to the Key Vault secret the key is
   to be kept in. To mask the published views too (step 4), set
   `databricks.readModelMasking.secretScope`, `secretKey` and `unmaskedGroup`
   as well: a secret scope that holds nothing else, the name of the key in it,
   and the account group whose members read unmasked. It has to be a group of
   the Databricks account: a group made in the workspace alone is not seen,
   and everyone would be served the masked rows. Optionally, list in
   `governance.maskingPublicDomains` the public domains of vendors and
   services the estate's text links to that the built-in list does not hold
   (`["vendor.example", "partner-docs.example"]`): their hosts are then kept
   in free text, in Ardoq and in the views (`ARDOQ_MASKING_PUBLIC_DOMAINS`).
   Never list a domain of the estate's own, and never a public suffix such
   as `co.uk` or `com.au`, which the bootstrap, Terraform and the sync
   refuse.
2. **Have the bootstrap make the key.** Nobody types, copies or sees it:

   ```bash
   export AZURE_KEY_VAULT_TOKEN="$(az account get-access-token \
     --resource https://vault.azure.net --query accessToken -o tsv)"
   export DATABRICKS_TOKEN="$(az account get-access-token \
     --resource 2ff814a6-3304-4ab8-85cb-cd0e6f879c1d --query accessToken -o tsv)"
   python scripts/bootstrap_platform.py --config platform_parameters.json \
     --ensure-masking-key
   ```

   Where the Key Vault secret does not exist, 32 random bytes are generated and
   stored in it; where the secret scope or its key does not exist, the scope is
   created and given the same key. Run again, it changes nothing. (The second
   resource is the application ID of Azure Databricks, the same in every
   tenant.) It prints
   what it did and never the key. Then run the bootstrap as usual and apply its
   named values and Terraform variables: the sync reads the key as
   `ARDOQ_MASKING_KEY`, a Key Vault reference like the Ardoq tokens.
3. **Check the classification.** Read
   `src/ardoq_sync/masking/classification.json`. A value that should be masked
   and is listed as `plain` is moved to `sensitive` with its kind; a pull
   request that adds an attribute, a source or a view column must classify it,
   or `tests/test_masking_classification.py` fails.
4. **Prepare the published views** (a deployment that publishes to Unity
   Catalog; skip it otherwise). Such a deployment must mask its views with
   its Ardoq environment, and its runs are refused until both are set (see
   "A run that is refused" below), so this comes before the flag. Make the
   account group `unmaskedGroup` names and add the sync's identity, the
   canonical job's identity and the people who need real values; a publisher
   that is not a member refuses to mask, because the platform reads its own
   views. Apply the Terraform: it gives the sync and the canonical job `READ`
   on the scope, and nobody else, and hands the job the same three settings.
   It also gives the job `CREATE FUNCTION` on the Gold schema, where the
   functions that mask are kept. The sync keeps its own beside its views, in a
   schema Terraform does not grant: as its owner, run
   ``GRANT CREATE FUNCTION ON SCHEMA arch.inventory TO `ardoq-sync-sp` ``.
   Without it the first masked run fails when it makes the functions. It fails
   there too in a schema made with `DEFAULT COLLATION UTF8_LCASE`: both schemas
   need the default, `UTF8_BINARY`.
   Two grants, on the tables in which the sync and the job say what they mask,
   fail until those tables exist; they are applied in step 5.
   **Give no reader access to the scope**: a reader needs `SELECT` on the view
   and nothing else, and whoever can read the scope can read the key.
   A steward group that is not the unmasked group loses its grants on the
   base tables it reviews with this apply, since they hold the real values:
   make the stewards who need them members of the unmasked group, or let them
   read the masked views.
5. **Turn on `feature.environment_masking.enabled`.** The next run of each
   source renames the components DEV and QA hold to their pseudonyms, in place,
   and rewrites their fields. The log says how many were renamed in each
   workspace; `ardoq.masking.state_changed` records that each environment is
   now `masked`. Nothing changes in UAT or production. In DEV, open a
   workspace: names read `masked-...`, mail addresses `u-...@masked.invalid`,
   and the component count is what it was.

   Where the canonical job runs on its own, the sync and the job take turns
   the first time, because each checks what the other says it masks:

   1. Run the sync. It writes what it masks into `masking_settings` in the
      read model's schema and is refused with `no_record`; nothing is pushed.
   2. Apply the Terraform, so the job may read that table. Run the canonical
      job: it finds the sync masked with its own key, masks the Gold views and
      writes its own `masking_settings` in the Gold schema.
   3. Apply the Terraform again, so the sync may read the job's table. Run the
      sync: it pushes the pseudonyms and publishes the masked read model.

   The next publication writes, beside every view, a table of its masked rows
   (`<view>__masked`), and rebuilds each view that has a sensitive column to
   serve those rows to everyone outside the group. Query a view as a reader outside
   the group: the names are the pseudonyms Ardoq shows. Query it as a member:
   the names are real.
6. **A Lakebase serving copy (Runbook 32).** A synced table carries no mask, so
   in a masked deployment Terraform makes each one from the table of masked
   rows (`<view>__masked`) and not from the view: the copy holds pseudonyms
   for every reader, whoever owns it. Setting `read_model_masking_secret_scope`
   changes the source of every synced table, and the apply replaces them:
   Databricks updates no synced table's definition in place, and the
   Terraform provider plans a new source as a replacement, deleting the old
   table first. Deleting a synced table drops its Postgres table, and the
   Postgres grants on it go with it. Between the two the copy does not exist.
   The pipeline of the new tables runs as the identity Terraform runs as and
   reads each `<view>__masked` table with that identity's privileges. The
   sync's identity owns those tables, and owning the schema is not enough:
   Terraform's identity needs `SELECT` on them, from a grant on the schema
   (or the catalog), which covers every table made later, or on each table.
   The grants of the API's identity in Unity Catalog go with the old tables
   too, and the same apply makes them again. In this order:
   1. Set `api_serving_store = "warehouse"` and apply, so the API reads the
      views while the copy is rebuilt.
   2. Finish step 5, so every `<view>__masked` table exists: a synced table
      whose source is missing fails the apply.
   3. As the identity Terraform runs as, `SELECT` one row from one
      `<view>__masked` table in each schema the copy reads (the read model's
      and, with the canonical model, the Gold schema). Where it is refused,
      have a schema owner grant that identity `SELECT` on the schema, or on
      each `<view>__masked` table.
   4. Apply the Terraform with the masking secret scope set and
      `-parallelism=1`, run the refresh job, and then run the grants of
      Runbook 32 step A.3 again: a new table is not in Postgres before the
      job has run.
   5. Check a name in Postgres: it is a pseudonym. Set `api_serving_store`
      back to `lakebase` and apply.

   Taking the masking away is the same in reverse: the copies are made from
   the views again. A member of the unmasked group who needs real values
   reads the view on the warehouse; the copy of a masked deployment never
   holds them.

**To work with real values in DEV or QA.** Turn on
`feature.environment_masking_unmask_dev.enabled` or
`feature.environment_masking_unmask_qa.enabled`. The next run of each source
renames that environment's components back to their real names, in place, and
sends real values. `ardoq.masking.state_changed` records that the environment
is now `unmasked`, and again when it is masked: alert on the event, and turn
the flag off when the work is done. Dashboards, references and what people
added to a component are kept across both switches, however often they are
made, because no component is made or deleted. After any change of state the
first run of a source with a flat catalogue sends its whole catalogue to that
environment, not only what changed, so that no item keeps the name of the
state before; that run takes longer, and the other environments, production
among them, are sent only what changed. In Databricks, join the group
`READ_MODEL_UNMASKED_GROUP` names for the same effect on the views; the
switches do not change who reads the views unmasked.

**To turn the feature off.** Turn `feature.environment_masking.enabled` off and
do nothing else. The sync's state says which environments hold pseudonyms, so
the next run of each source renames them back in place
(`ardoq.masking.state_changed` records `reverting`), and once a whole run has
reached every source without a failure the state is cleared (`off`). Keep
`ARDOQ_MASKING_KEY` set until then: a run that finds pseudonyms on record and
no key stops, since it could not find the components again. Take the three
`READ_MODEL_*` masking settings away with the flag, in the same change, to
publish the views unmasked again. A canonical job that runs on its own does
not unmask a view because its settings are gone: in the same Terraform change
set `read_model_masking_removed = true`, which tells it
(`READ_MODEL_MASKING_REMOVED`) that the masking was taken away on purpose.
Without it the job stops at its views and audits `canonical.masking.refused`
with `views_masked`. Unset the variable again before the deployment is masked
another time; Terraform refuses the two together.

A source that was switched off while its environment was renamed back keeps
the environment `reverting`, and the log names it at the end of each run:
its components still carry pseudonyms. Enable the source for one whole run,
then switch it off again.

**A run that is refused.** Before it pushes or publishes anything, the sync
checks that the deployment's masking settings agree, and audits
`masking.agreement.refused` with the reason when they do not:

| Reason | What to do |
|---|---|
| `read_model_unmasked` | The Ardoq environment is masked and the views are not: set the three `READ_MODEL_*` settings (step 5). |
| `ardoq_unmasked` | The views are masked and Ardoq is not: turn the flag on, or take the three settings away. |
| `no_key` | The views are masked and `ARDOQ_MASKING_KEY` is not set: run `--ensure-masking-key` and apply the named values. |
| `key` | The secret scope does not hold the key the Key Vault holds, as after a key command that wrote one and failed on the other: run `--repair-masking-key`, which writes the scope again from the Key Vault and makes no key. `--ensure-masking-key` leaves a scope that holds a key as it is and does not clear this. |
| `canonical_masked`, `canonical_key` | The canonical job masks differently: give its Terraform variables the same three settings, apply, and run the job. |
| `no_record` | The canonical job has not yet said what it masks: run it once, then apply the Terraform again so the sync may read `masking_settings` in the Gold schema (step 5). |

Before that check, the sync refuses with `masking.environment.refused`:
`no_maskable_environment` where the feature is on and the deployment has no
DEV or QA tenant (see "Number the tenant" above), `public_domains` where it
has one and `ARDOQ_MASKING_PUBLIC_DOMAINS` holds a value masking cannot use
(the message names the fault, not the value: correct the setting, or the
bootstrap's `governance.maskingPublicDomains`), and `no_key` where it has one
and no key.

A canonical job that runs on its own checks for itself before it refreshes a
view, fails its Gold task and audits `canonical.masking.refused`:

| Reason | What to do |
|---|---|
| `no_sync_record` | The sync has not yet said what it masks, or the job may not read it: run the sync once (it writes the row before it checks the job), then apply the Terraform so the job may read `masking_settings` in the read model's schema. |
| `sync_unmasked` | The job masks and the sync does not: the job's Terraform variables name a masking secret the sync's named values do not. Give both the same three settings, or take them from the job. |
| `sync_key` | The two mask with different keys: give both the same scope and key name, and run `--repair-masking-key` if the scope is stale. |
| `no_read_schema` | The job masks and its environment lacks `UNITY_CATALOG_SCHEMA`: apply the Terraform. |
| `views_masked` | The job does not mask and found a Gold view masked: its settings went missing. Put them back, or, to take the masking away on purpose, set `read_model_masking_removed = true` (see "To turn the feature off"). |

After a change to the masking settings the sync is refused once; run the
canonical job, then the sync.

**To change the key.** Every pseudonym is worked out from the key, so a new key
gives every component a new name. The sync refuses to run with a key other
than the one its state says the pseudonyms were made with. So:

1. Turn `feature.environment_masking.enabled` off and take the `READ_MODEL_*`
   settings away; let a whole run rename every environment back (the state
   reads `off`).
2. `python scripts/bootstrap_platform.py --config platform_parameters.json
   --rotate-masking-key`: a new key is written to Key Vault and to the secret
   scope.
3. Put the settings back and turn the flag on. The next run renames in place
   to the new pseudonyms, and the next publication rewrites the masked rows.

Component IDs, references and dashboards are kept throughout. A saved Ardoq
search or a dashboard filter that names a pseudonym no longer matches, and the
old key is in Key Vault's version history until that version is purged.

**When the old key is lost** while an environment still holds its pseudonyms
(the key was rotated before the rename back, or the secret was deleted), the
sync refuses every run: it cannot find the components again, and nothing can
turn a pseudonym back into its name.

1. Look for the key first. Key Vault keeps every earlier version of the
   secret until it is purged, and a deleted secret for its retention period:
   make the old version the current one (or recover the secret), run
   `--repair-masking-key`, and change the key as above.
2. If it is gone, the masked environments are built again. In each DEV or QA
   tenant the deployment pushes to, purge the workspaces the sync writes to
   (Runbook 2). What people added to those components there, and every
   dashboard reference to them by ID, is lost; UAT and production are not
   touched.
3. Run `--rotate-masking-key`, or `--ensure-masking-key` where the secret is
   gone, so that both stores hold one new key.
4. Reset the sync state (Runbook 3 gives the command), which forgets the
   fingerprint of the lost key and makes the next run a whole one. Run the
   sync, and the canonical job where it runs on its own: every component is
   created under its new pseudonym, and UAT and production are aligned by
   name as on any whole run.

**The enterprise entity ID, after the upgrade that masks it.** The canonical
model's ID of an entity (`ENT-` and sixteen hexadecimal digits) is made from
its source's name and its record's ID with no key, so it is masked as an
identifier ([ADR 0070](adr/0070-mask-the-enterprise-entity-id-in-dev-and-qa.md)):
a reader outside the unmasked group is served `masked-` and twelve
hexadecimal digits in every column that holds one, the same for one entity in
every view, so joins, filters and counts on it hold. The API and the MCP tools
return that form and take it back; a production ID sent to a masked
deployment finds nothing. Members of the group, UAT and production see no
change, and no ID in a base table changes.

**Order.** Upgrade the jobs before the API and the MCP server, in every
environment, production included, and let the canonical job run once before
the API is rolled out. The findings view gains the columns `subject_id` and
`subject_name` with that run, and the API serves them as two new fields of a
data quality exception. The other order works and loses nothing but time: an
API deployed first finds the view without the two columns, serves every
finding without the two fields, logs `The Gold view vw_data_quality_exceptions
has no column subject_id, subject_name yet` once a minute, and serves them
within a minute of the job's first run, with no restart. That needs the API's
identity to be shown the view's columns by the catalog's information schema.
Where it is refused them, the log says once `The columns of the Gold view
vw_data_quality_exceptions could not be read`, the view is read by name, and
the collection and the two MCP tools over it fail until the job has run: with
the jobs first, such an API serves every finding whole. Where the API serves
from Lakebase (Runbook 32), a copy made before that run refuses the read of
the collection, which the warehouse then answers, until the copies are
refreshed (step 2).

1. Run the sync and the canonical job once each. Each rebuilds its views and
   writes their masked rows; until then the tables of masked rows
   (`<view>__masked`) hold the IDs they held.
   `vw_fact_entity_relationships_current`, which held no sensitive column,
   becomes a guarded view like the others.
2. Where the API serves from Lakebase (Runbook 32), refresh the copies. The
   copy of `vw_canonical_entity_current` is keyed by the masked ID from then
   on; the column keeps its name and type.
3. Nothing is to be done for the evidence. Each envelope's masked form is
   kept beside the rules it was made under (`masked_rules` in the read model's
   evidence table: a keyed fingerprint of the classification, the public
   domains and the masking's version). The publisher of this release has other
   rules than the form of any envelope masked before it, a site rotation
   envelope with the real ID among them, so from its first publication
   `v_evidence` serves a masked reader no content and no digest for such an
   envelope, and each publication of evidence makes the newest of them
   again: up to 2,000 envelopes, and up to 6 MiB of their content counted in
   characters, whichever is reached first. The same happens by itself after
   any later change of the classification, of `MASKING_PUBLIC_DOMAINS` or of
   the key. The newest are served first.

   While an envelope waits, the API does not list it for a masked reader
   (`GET /api/v1/evidence`) and answers its record, its content and its
   verification with 404 `evidence-not-available`, whose detail says `has no
   masked form yet; a later publication of the read model makes it`. It is
   no sign of tampering: the API never answers `digest_valid: false` for an
   envelope that only waits. A dashboard or an MCP tool that reads the newest
   envelope of a category reads the newest that has its masked form. Between
   the upgrade and the first publication that is none of them. An envelope
   the publisher could not read or verify answers the same 404 with `could
   not be masked` for as long as the rules stand, and
   `read_model.evidence.unmaskable` counted it. Members of the unmasked
   group, UAT and production are answered as before.

   How long it takes, in publications of evidence (one for each sync run):

   | Envelopes waiting | Each up to | Publications |
   |---|---|---|
   | 1,000 | 6 KB | 1 |
   | 1,000 | 9 KB | 2 |
   | 10,000 | 3 KB | 5 |
   | 10,000 | 9 KB | 15 |

   That is the larger of the envelopes waiting divided by 2,000 and their
   characters together divided by 6,291,456, rounded up. With a sync run each
   hour, 1,000 envelopes are served again within an hour or two and 10,000
   within five to fifteen hours. Each publication is longer by about a second
   for it where it was measured (ADR 0070).

   To watch it: the audit event `read_model.evidence.masked` says how many
   were made in a publication, and `read_model.evidence.masking_pending`, with
   the log line `envelope(s) wait for their masked form`, how many still
   wait after it. Neither is written once none waits. Or count
   them, with the rules of the newest masked envelope:

   ```sql
   SELECT masked_rules, count(*), max(created_at)
     FROM <catalog>.<read model schema>.evidence
    GROUP BY masked_rules;
   ```

   One value means every envelope is served under the current rules. Only as
   a fallback, to have every envelope made again when no rule changed, clear
   the record as the identity that owns the table; the view stops serving
   their masked form at once, and the next publications make it again:

   ```sql
   UPDATE <catalog>.<read model schema>.evidence SET masked_rules = NULL;
   ```
4. A saved query or a dashboard filter that names a real ID matches nothing
   in the masked deployment: read the ID again from a view.

**Known limits.** Masking is pseudonymisation. Someone who holds a list of the
estate's hosts or assets can match parts of a masked environment to it: plain
attributes go as they are (operating system, version, size, region, location,
support group, vendor, lifecycle dates), and so do the shape of each tree and
the references between components, so a host with a rare combination of them
can be recognised. Do not give DEV or QA to someone who may not know the
estate. A name kept as text (a job's, a diagram's, a product's) keeps its
words, except the masked names of its own tree, which read as their
pseudonyms there too (a Kubernetes namespace shows its cluster's pseudonym,
and two IBM ACE applications of one name the pseudonyms of their servers). A
field's text longer than its limit ends between two words (ADR 0067), so
a mail address, a host name, an IP address or an account ID is sent whole
and masked, or not at all; a name of several words that the limit falls
in can still show its first words. A
DEV and QA stay readable to the people who develop and test against them:
free text keeps its words and loses only the values of the approved kinds,
in the forms they are normally written in (ADR 0061 lists them, the
ordinary texts that still change and the rarer forms that are not found).
A host's qualified name in free text is found by its shape (`web01.corp`,
`sql07.corp.example.com`, also `db_01.corp.example.com`,
`_ldap._tcp.dc01.corp.example.com`, `*.apps.corp.example.com` and a name with
an accented letter) and replaced; a person's name inside free text is not
found, nor is a host a sentence names by one word that its tree does not
hold. A host under a suffix that the lists in
`src/ardoq_sync/masking/text_patterns.py` (`HOST_PRIVATE_SUFFIXES`,
`HOST_PUBLIC_SUFFIXES`) do not hold stays: `.prod` and `.lab` are listed
among the private suffixes, under which two labels make a host
(`host1.prod`); `.eu`, `.ai`, `.global` and `.ad` among the public ones,
under which it takes three, so `acme.eu` and `sql07.ad.acme` stay and
`db01.corp.ad` does not; `.systems`, `.aws` and every other suffix not
listed keep their hosts until the suffix is added to the list. A vendor's
own host under a well-known public domain (`PUBLIC_DOMAINS` in
`src/ardoq_sync/masking/public_domains.py`: `kubernetes.io`, `istio.io`,
`github.com`, `learn.microsoft.com`, `docs.aws.amazon.com` and the other
vendors' sites it lists) stays, subdomains included, so links, registries and the keys of
Kubernetes labels (`sidecar.istio.io/inject`) read as written. Under a
suffix a vendor names its customers' hosts under (`TENANT_SUFFIXES` in the
same file: Azure Storage, SQL, Service Bus, Redis, Cosmos DB, PostgreSQL,
MySQL, MariaDB, AI Search, AI services accounts, Key Vault, App
Service, Container Registry, Databricks and public IP names; S3, RDS,
load balancers, API Gateway, EKS, ElastiCache, OpenSearch, Redshift and
EC2 names and an account's sign-in page; Databricks, Salesforce, Oracle
Fusion, ServiceNow, Atlassian, Okta, Slack, Collibra, IriusRisk and Ardoq
sites), the labels in front are the estate's and are replaced and the
suffix stays: `sqlfake01.database.windows.net` reads
`<host>.database.windows.net` in a view. An estate's host under a vendor's
domain that is no tenant's suffix (`orders.corp.azure.com`,
`corpfake.servicenow.com`) stays in Ardoq unless its tree holds it, and in a
view always. To keep the hosts of another public domain, list it in
`ARDOQ_MASKING_PUBLIC_DOMAINS` (bootstrap `governance.maskingPublicDomains`,
Terraform `masking_public_domains`): comma-separated domains of two labels
or more, none a public suffix such as `co.uk`, at most 200; the next run and
the next publication of the views use it, and the views are rebuilt. The
sync logs a value it cannot use as a warning, without the value, and leaves
it out; with `feature.environment_masking.enabled` on it then refuses to
start (`masking.environment.refused`, reason `public_domains`), and with the
flag off it runs. Masked views refuse the value too. A file's name (`config.prod`, `.env.local`) and a
package's named in reverse (`com.example.app`) stay. A name of more than 64
labels before its suffix is not found, and an IPv4 address written with
leading zeros (`010.001.002.003`), in hexadecimal or straight after a
version word (`version 10.20.30.40`) stays; a dotted quad after a version
word or a listed product (`Oracle 19.3.0.0`, `v4.0.0.0`) is a version and
stays, unless a port or a word of an address follows the product
(`Oracle 10.1.2.3:1521`, `Oracle listener 10.1.2.3`) or its first number
has three digits (`Oracle 192.168.1.10`), which no listed product's
version has. A version after a
product that is not listed (`NSX 4.1.2.1`, `iDRAC 6.10.30.00`) reads as an
address: another address in Ardoq, `<ip>` in a view. A cost written into
text (`Cost: $12,450.00/month`, `48,000 EUR`, `budget 50,000`,
`cost of 1200 per month`, `Cost: 4500`, `cost=1200`, `budget 250k`,
`CHF 1'200.00`, `$10,000-15,000`, `$5 a month`, `$5/user/month`) loses its
figure to `<amount>` and keeps what says it is money; shell text
(`kill -9 $PID`, `rotate.sh $1 $2`, `cd $1/src && make`, `seq $1 100`,
`echo $10 $11`), a setting or a count after a cost word
(`ip ospf cost 100`, `ip ospf cost: 100`, `token budget 4096`,
`budget 1,500 hours`, `amount 1 1000`), a document's number
(`Bill 1042`) and a code that is also a word beside a bare number
(`CAD 2024 licence server`) read as written, and so does a bare figure
after a cost word with no colon, no equals sign and no period after it
(`budget 50000`, `price 499`), which is a limit. A dollar sign and one
digit before a price's period or unit changes in shell text too
(`echo $1/day`), and so do three digits after a cost word and a period
(`amount 100 per hour limit`); ADR 0061 lists both. A MAC address is not
on the approved list and stays.
An account written `DOMAIN\user` in a sentence is found and replaced, by
the engine and by the views alike (see the shapes of names below). One
real cost that
someone knows
reveals the factor every cost is scaled by. In a view, free text has its
addresses, account numbers, resource identifiers and projects replaced by
fixed placeholders, a host's qualified name by `<host>`, and a host named by
one word or a person's name in it is not found at all: SQL has no tree to
take the names from, so a column that may hold one is classified `name`. An
address is found at the end of a sentence, next to punctuation and joined to
a word by a hyphen; an IPv6 address glued to a letter is not, since a
letter may be one of its digits, and an address followed by `:<port>` keeps
the port. A host or a mail address next to punctuation or a space of any
script (an ideographic full stop, a guillemet, a no-break space) is found,
and the word beside it kept: only a letter, a mark or a digit continues a
name. A host ends at its last label, so a letter that is not ASCII straight
after it (the next word of Chinese, Japanese, Korean or Thai text) does not
keep it; a word of such a script written straight before a host is taken into
its pseudonym. A UUID written without hyphens is found glued to a letter or an
underscore, and held in only by another hexadecimal digit. A word of a tree
name may be in any alphabet, and a name is found whatever its capitals and
however its letters are written (an accent as one character or two, a
full-width letter, a sharp s as `ss`, a Turkish dotted or dotless I as `i`);
a name inside a run of a script written without spaces, with no change of
script around it, is not found, and nor is one written with an invisible
character inside it (a soft hyphen, a zero-width joiner). A value
with a shape is found before the names of its tree are replaced, so a
component named `prod` or `10` leaves a host and an address whole, to be
replaced as such, and a name kept as it is (a region) loses an account or a
tenant written into it. The names of vendors, clouds and products in
`PUBLIC_WORDS` (`src/ardoq_sync/masking/names.py`), and a part of a
told-apart name shorter than three characters (`db` of `db (eu-west-1)`),
are not looked for alone where they are only part of a masked name, so
`AWS Config should be enabled` keeps `AWS`; one that is the exact name of a
masked component (a host named `sap`, an account named `Snowflake`) or a
masked field's value (an owner `jo`) is replaced wherever it stands. Two names of one workspace that share a pseudonym are
pushed under a longer one each (`ardoq.masking.qualified`); in a flat
catalogue the later of the two is, found by the mark each masked component
carries at the end of its description. Two names of one tree that read alike
once their tree's names are replaced are told apart by their parents'
pseudonyms, and where that is not enough by eight digits of a digest under
the key; a component whose name is kept carries a `Masking mark:` line in its
description, by which it is found again. The mark, the qualifier and the
longer pseudonym share no digits with any pseudonym. A value of the tree that
left it stays masked in a kept name, a description and a free-text field that
name it, however they write it. A file beside the sync state keeps, for every
name a masked tree holds, a digest under the key, its pseudonym and its number
of words (`masking_departed_names.json`, by workspace and source, holding no
real value and nothing made without the key: 51 to 75 bytes a name, 19.5 MiB
for a tree of 100,000 nodes with three name fields, at most 1,000,000 names
and 128 MiB). It is written before each masked push that brings a new name,
so a run that stops has left its names on record. A name on record that
the tree no longer holds has left, and a run of words of the tree's text is
replaced by its pseudonym only when the digest of that run is the one on
record. Nothing is read back from an environment to decide it, so a
description or a `Masking mark:` line changed by hand in DEV or QA no longer
loses a name. An environment masked again, or added later, is sent the same.
A kept name dropped before masking started, or while the feature was off,
is masked whole, and the names and text that hold it are masked in
the same run, in every masked environment: each reads its workspace once
before the tree is pushed.

**When the record withholds a push.** A masked environment is sent nothing
of a tree whose record cannot be trusted; the run logs an error that says
`the tree is not pushed masked`, the audit trail holds
`ardoq.masking.withheld` with the environment, the workspace and a reason,
and the environment is left drifted as after any failed push. Unmasked
environments are pushed as usual.

| Reason | What it means | What to do |
|---|---|---|
| `unreadable` | The record is not provably whole (`ardoq.masking.record_unreadable`, once a run, with a log line `No tree is pushed masked this run`). The names that left are in the record that is missing, so no tree is pushed masked this run. The log says which case it is: see the table below. | Follow the case in the table below. |
| `unsaved` | The record could not be written before a push: the volume is full or read-only, the file would pass 128 MiB, what the file held after the write was not what was written to it, or another process wrote the file since this run read or wrote it (the log says `another process wrote it since`: a maintenance command such as `--migrate-iriusrisk` run while a job syncs). A file at the count of a write of this run that failed is this run's own only where it holds the text the run tried. | Fix the volume and run again; the record in memory was not lost, and the next push writes it again before it sends. Where another process wrote it, let that process finish and run again: the next run reads what it wrote. Do not run a command that pushes masked trees beside a sync. |
| `record_replaced` | At the end of the run, the record's file no longer held what this run last wrote, or was gone: another process wrote it over between this run's check and its rename, the last step of a write, or took it away, and the names this run added are gone from it (the log says `no longer the one this run wrote`). The state's count is stamped `unreadable`, so the next run refuses every masked push with `does not say which record`. The store checks as late as it can, once the new text is written beside the file, so only a write within the time of one rename is lost; it finds that after the fact and cannot prevent it, since a volume offers no exclusive create. | Stop the other process. Put back the newest copy of the record and set `masking_names_generation` in the state to the `generation` it starts with; or reset the record (below). |
| `full` | The record holds 1,000,000 names and too few of them are names that left and that no text names, which are the only ones dropped to make room. | Tell the platform team: the estate has outgrown the bound (`MAX_ENTRIES` in `src/ardoq_sync/masking/departed.py`, with `MAX_MASKING_NAMES_BYTES` in `src/ardoq_sync/store/databricks.py`). Nothing is lost meanwhile; the environment stays as the last push left it. |

A warning that names were dropped from a full record, without a refusal,
says that room was made from names that had left and that no text named,
the text of the tree being pushed included: tell the platform team as well,
since the next step is the refusal.

**The record is whole, or the run refuses.** The file is one JSON object,
`{"generation": <count of its writes>, "names": {<workspace>: {<source>:
{"key": <fingerprint>, "names": {...}}}}}`, and the sync state holds the
count it last saw under `masking_names_generation`. A masked push needs a
record that is whole and well formed, or a deployment that never wrote one
(no file and no count in the state). Each other case refuses with
`unreadable`:

| What the log says | What happened | What to do |
|---|---|---|
| `could not be read` | The file could not be opened or read: a permission, an input or output error, a time-out, a folder or a link in its place, not JSON, or larger than 128 MiB. Only a file that is not there is taken for absent. | Fix the volume or the permission and run again. A damaged file: put back the newest good copy of it. A copy is accepted where its count is at least the one the state saw, but after a run whose state could not be saved the file counts more writes than the state does, and only the newest copy holds every name written. |
| `is not one` or `is not wholly a record` | The file is JSON but not the record: another member than `generation` and `names`, no count, or a workspace, source, part, key or name of the wrong shape. Nothing of it is read as empty. | Put back the last good copy, as above. |
| `is gone` | There is no file, and the state says one was written. | Put the file back from its newest copy. If there is none, reset the record (below). |
| `is an older one` | The file's count is lower than the one the state saw: it was put back from an older copy, and lacks the names written since. | Put back the newest copy. If there is none, reset the record (below). |
| `does not say which record` | The state's `masking_names_generation` is not a count. It reads `unreadable` where the state was reset while it could not be read and the record file could not be read either, so nothing could say which record the deployment had. | Once the record file reads again (put back the newest copy of it), set the key in the state file to the `generation` the record file starts with; or reset the record (below). Deleting the file does not help: the run still refuses. |
| `was not read` | A push was made by code that never read the record. | This is a defect: report it. Nothing was sent masked. |

**Resetting the record.** Where the record is lost and no copy can be put
back, accept the loss explicitly:

```bash
python -m ardoq_sync.main --reset-masking-names forget-departed-names
```

It removes `masking_departed_names.json` and the count in the sync state,
and writes the audit event `ardoq.masking.record_reset` with the count it
removed. The next masked run starts a record as a first run does. Every
name that left its tree before the reset is then known to nothing: a kept
name, a description or a free-text field that still writes one is sent to
DEV and QA with the real name in it, until that text changes. Any other
word after the option, an empty one included, changes nothing, exits with an
error and is audited as `ardoq.masking.record_reset_cancelled`; it never
runs a sync. Never delete the file by hand:
the next run refuses (`is gone`).

No other reset touches the record: `reset_state` and `reset_sources` start
the sync state over, keep the count and leave the file as it is. A reset of
a sync state that could not be read takes the count from the record file;
where that file cannot be read either, the new state holds `unreadable` in
the count's place, and every masked push refuses with `does not say which
record` until the count is corrected or the record reset (see the table
above). Never
delete it to "clean up" DEV or QA; it is what keeps a name that left out of
them. A part of it is discarded only when the masking key changes.

A record an earlier version kept inside the sync state
(`masking_departed_names`) is moved into the file by the first run that
reads it, and the key is taken out of the state; nothing is to be done.

Known limits of that record, each sending a real name in clear where a text
still writes it:

- A name of more than 24 words is replaced only where it is the whole of a
  text.
- A name of several words written with other characters between its words
  than the component had (`fake-srv-2` for `Fake Srv 2`) is not found.
- A component's exact name that is a vendor's or product's word
  (`Snowflake`) is that word again once the component has left, which shows
  a reader who kept the earlier text what that pseudonym stood for.
- A name that left before the key was changed is not known under the new
  key, unless an environment still holds its component.
- A name that came and left while the feature was off, or before a key was
  set.
- A record that was reset knows no name that left before the reset.
- A name that came and left while every push that held it was refused
  (`unreadable` or `unsaved`): fix the record before the name can leave.
- A record lost together with the sync state reads as a first deployment,
  and so does a file deleted after a deployment's first masked push and
  before the first save of its state. A record and a sync state put back
  together from copies of the same time lack the names that came and left
  since. A record put back alone is refused where its count is lower than
  the one the state last saved. After a run whose state could not be saved,
  the file counts more writes than the state says, and an older copy whose
  count lies between the two is accepted though it lacks the names of the
  later writes: always put back the newest copy of the file.
- A name dropped from a full record (see the warning above) that the text
  of a later push names again.

A name that is a common word is replaced wherever the word is written while
its component is in the tree and after it left; nothing is shown, and the
text reads worse.

A cloud account, subscription or tenant ID reads by its last four
characters, in a field, in free text and in a view alike:
`0f8fad5b-d9cb-469f-a165-70867728950e` reads
`********-****-****-****-********950e`, the same 32 hexadecimal digits
without hyphens read 28 asterisks and `950e`, `123456789012` reads
`********9012` and `1234-5678-9012` reads `****-****-9012`. Two IDs that end
in the same four characters read alike: tell them apart by what surrounds
them (the account's or the subscription's component, the region, the
source), not by the string alone, and do not join two masked tables on such
a column. Where an ID is a component's name or a part of one, it keeps a
keyed pseudonym of its own instead (a UUID becomes another UUID, twelve
digits twelve other digits), so two accounts that end alike stay two
components with their own IDs. A number held as a number in an identifier's
field becomes another number of as many digits.

Free text also loses these shapes of names of people, accounts and
directories, in the engine and in the views alike:

- A URL that names a password (`https://svcfake:...@host`): the user, the
  password and the host are replaced together, by one mail pseudonym and in
  a view by `<address>`, whatever the host is (a name of one label or
  several, an IPv4 address, an IPv6 address in brackets) and whatever the
  password holds but a space, a tab, a new line or a slash (one is written
  `%2F` in a URL). The two slashes may stand without a scheme or be written
  `\/\/` as in JSON.
- The user a URL names without a password (`ftp://jofake@host`), up to the
  first slash after the scheme: `https://host:8443/path/jo@example.com`
  loses the mail address only.
- A mail address with its local part between quotes (`"jo fake"@example.com`),
  with an address in brackets for its domain (`jo@[10.1.2.3]`), and a
  guest's (`jo_example.com#EXT#@corpfake.onmicrosoft.com`), whole. A package
  and its version (`react@18.2.0`), an image's digest (`nginx@sha256:...`), a
  file (`icon@2x.png`) and `git@github.com:org/repo.git` stay.
- The values of the parts of an LDAP distinguished name, whose keys are kept
  (`CN=Jo Fake,OU=Staff,DC=corpfake` is shown as
  `CN=masked-...,OU=masked-...,DC=masked-...`, and by a view as
  `CN=<name>,OU=<name>,DC=<name>`), with spaces around the equals sign
  (`CN = Jo Fake, OU = Staff`), between quotes (`CN="Fake, Jo"`) and parted
  by commas, semicolons, plus signs, slashes, new lines or a full stop and a
  space. A DN needs a `CN`, `UID`, `OU` or `DC` part, or one that names a
  person (`givenName`, `sAMAccountName`, `userPrincipalName`,
  `emailAddress`): `CN` and `UID` are read alone unless the value is a bare
  number or one word in small letters (`uid=1000`, `cn=config` stay), `OU`
  and `DC` only beside another part, and `O`, `L`, `ST`, `C`, `E`, `SN`,
  `street` and `mail` only beside one of those, so `O=1, L=2` and
  `Priority: O=Open, C=Closed` stay. A value in a sentence stops before a
  word in small letters: `the admin CN=Jo is on call` becomes
  `the admin CN=<name> is on call`.
- A Windows account written with its domain, both parts: a NetBIOS domain
  in capitals (`CORPFAKE\svc-fake`, `CORP_FAKE\jo`), a qualified one
  (`corp.fake.example\jo`) or `.` for the machine, with the backslash
  doubled as in JSON or written `%5C`. The account has an account's shape:
  a small letter first, a full stop between two names, a `$` last or a
  service account's prefix (`svc`, `srv`, `sa_`, `adm-`); a capitalised
  word is a folder (`HR\Payroll`, `FY27\Q1`, `BIN\Release`), and so are
  `WINDOWS\system32` and the other folders of Windows. After `log on as`,
  `logon as`, `run as`, `runas /user:` or `user:` any domain and account are
  one (`run as Corpfake\Jdoe`). The engine also takes a domain of one
  word in small letters (`corpfake\jo`) where the tree's mail addresses,
  user principal names or hosts use it; a view does not. `either\or`,
  `Dev\Test`, `50\50`, `NT AUTHORITY\SYSTEM`, `BUILTIN\Users` and the other
  principals Windows names, a registry path (`HKLM\SOFTWARE\...`),
  `logs\app.log`, `line1\nline2` and `name\s+value` are no account.
- A Windows path is kept to its end (`C:\Program Files\Fake`,
  `\\filesrv\share\dir one\file.txt`, `HKLM\SOFTWARE\Microsoft\Windows NT`),
  but for the server of a UNC path (`\\<host>\share` in a view) and the
  account of a home directory.
- The account of a home directory: `/home/<user>/`, `/Users/<user>/`,
  `/export/home/<user>/`, `~<user>/` (in a URL's path too),
  `C:\Users\<user>\` and a file server's home share
  (`\\fs01\users\<user>`, `home$`, `profiles$`). `Public`, `Default`,
  `All Users`, `Administrator` and the other directories every machine has
  stay, and so do the accounts of cloud images (`ubuntu`, `ec2-user`,
  `azureuser`, `opc`, `centos`, `root` and a few others).
- A Kubernetes service account's name in
  `system:serviceaccount:<namespace>:<name>`; the namespace stays.
- A mail address a URL encodes (`jo.fake%40corpfake.example`), an encoded
  Azure identifier, ARN or GUID, and the step of a OneDrive personal site
  (`/personal/<user>/`). A mail address needs a full stop in its domain
  (`main@4f2a9c1` stays) unless `ssh`, `scp`, `sftp` or `mosh` writes it;
  `user@example.com` and the other placeholders of documentation stay, and
  so do a vendor's role addresses under its own domain
  (`noreply@github.com`).

The engine and a view differ in these, and in nothing else known: the
engine replaces the tree's names wherever its text repeats them, an account
whose domain is one word in small letters that the tree's names use, and a
host the tree holds under a vendor's domain, none of which a view, holding
no tree, can know; a view shows an Azure identifier, an ARN of an identity
and a Google Cloud path as one `<resource>` where the engine keeps their
shape, a tenant's host as `<host>` and its suffix where the engine shows a
pseudonym and the suffix, and a version read as an address as `<ip>` where
the engine shows another address; a view replaces an IPv6 address written
straight after an IPv4 address with nothing between them
(`10.9.8.7D::1:2:3`) and the user of a URL before a placeholder a text
copied out of a view already holds (`https://svcfake<address>/x`); and a
view shows the character U+FDD0 as a full stop.

A few ordinary texts still change, in both forms, because they have the
shape of an approved kind. Expect these in DEV and QA, and do not report
them as defects:

| Text | What a view shows |
|---|---|
| `order 123456789012`, `phone 1234-5678-9012` | `order ********9012`, `phone ****-****-9012`: the shape of an AWS account, by its last four digits. |
| `md5 d41d8cd98f00b204e9800998ecf8427e`, a GUID of a build or a request, a trace's 32 digits | `md5 ****************************427e`, `********-****-****-****-********7890`: the shape of a tenant or subscription, by its last four characters. |
| `project: my-project-01` | `project: <project>`: an ID after the words that say a project's ID follows. |
| `docs.example.com`, `feature.flags.app` | `<host>`: three labels under a public suffix. List a public site's domain in `ARDOQ_MASKING_PUBLIC_DOMAINS` to keep it. |
| `NSX 4.1.2.1`, `iDRAC 6.10.30.00`, `Splunk forwarder 9.1.2.0` | `<ip>`: a dotted quad after a product that is not listed. |
| `uid=svc_backup`, `Issued by CN=Microsoft Azure RSA TLS Issuing CA 03` | `uid=<name>`, `CN=<name>`: the value of a `UID` or a `CN`, a certificate authority's too. |
| `\\fileserver\share\dir` | `\\<host>\share\dir`. |
| `invoice 12345` | `invoice <amount>`: a figure after a word that says it is a cost. |

ADR 0061 lists every one, with how many texts of its two corpora each
changes.

What these shapes do not find, and what to do where a field holds one
(classify the field as `name`, or as `id` for a credential-like value);
the tree's own names are replaced wherever its text repeats them, so each of
these stays only where the tree does not hold the value:

- A person's name inside a sentence (`Owner: Jo Fake`) and a user named by
  one word in a command (`sudo -u jofake`).
- An estate's host under a vendor's domain that is no tenant's suffix
  (`orders.corp.azure.com`, `corpfake.servicenow.com`) or under a suffix
  that is not listed; an IPv4 address written with leading zeros, in
  hexadecimal or as one number, or straight after a version word or a listed
  product with no port and no word of an address; an IPv6 address of two
  groups (`fd12::5`); a GUID glued to a word that ends in a hexadecimal
  letter; a project after `project` alone with no digit
  (`project payments-prod`); a figure after a cost word of fewer than three
  digits, a year or a percentage; a range written with a hyphen and one sign
  (`$12,500-15,000`), and the second figure of `budget 12,500 to 15,000`.
- An attribute written with a colon (`sAMAccountName: jfake01`), one joined
  to a word before it (`x-CN=Jo Fake`), one outside the list, one of the
  attributes read only beside another part where none stands
  (`O=Corpfake Ltd, L=Fakeville, C=GB`), and a `UID` or `CN` whose value is
  one word in small letters (`UID=jofake`) or begins with a number and a
  space (`CN=1234 Jo Fake`).
- An account whose domain is in small letters or dotted without a host's
  ending (`corpfake\jo`, `corp.fake\jo`) unless the tree uses it, and in a
  view always; one whose domain mixes capitals and small letters
  (`Corpfake\jdoe`) or whose account is a capitalised word
  (`CORPFAKE\Jdoe`), unless a word of a login stands before it; one with a
  space in it (`CORPFAKE\Jo Fake` keeps `Fake`);
  one written with a slash (`CORPFAKE/jo`); and one straight after a path
  with one space between them where it begins with a capital letter or a
  digit (`C:\Temp CORPFAKE\jo`).
- A user or a password in a query string or after a semicolon
  (`?user=jofake`, `;user=dbfake;password=...`); a URL's user or password
  with a space, a tab, a new line or a slash in it; a password longer than
  256 characters between two at signs.
- The path of `git@host:org/repo`, and an organisation on a public host
  (`git@github.com:corpfake/x`).

A source's part of the record is kept through a read that comes back empty,
partial, withheld or failed, and names are dated as having left only by a
whole run, for the sources that run pushed. The names a source has on record
are looked up in every workspace it has a part in, so a source moved to
another workspace is read against the record it left behind, and a name that
left the source's tree in one workspace is masked in its text in every
other. No part is dropped for its age: that of a source whose connector was
removed stays, and is read again when the source is put back. With the
feature on and a key set, a push to an environment unmasked by its switch
writes its tree's names down too, so a name that came and left in that time
is known once an environment is masked again; a record that cannot be read
or written does not stop such a push, which logs
`the names of the tree were not written down while the environment is
unmasked`. While a
name of a tree has left and is on record, each push of that tree to a masked
environment digests every word of its text, about six seconds for 100,000
nodes described in fifty words each; while none has, no word is digested.

A flat item in its grace period is
not sent to an environment that never held it. Two items of one source whose
`item_id` share a pseudonym, once in about 2^48 pairs, fail the refresh of
that one Lakebase copy. Among 10,000 IPv4 addresses about three pairs read
alike. An evidence envelope that cannot be read or verified to be masked is
marked (`read_model.evidence.unmaskable`) and a masked reader is served none
of it: the API answers its ID with 404 `evidence-not-available`. A
component the model no longer holds cannot be renamed back to a real name
nobody knows any more: it keeps its pseudonym until it is deleted after its
grace period. The masked rows of a view are as of the last
publication. Evidence published before the views were masked, or masked
before the classification, the public domains or the key changed, is given
its masked form by the publications that follow, newest first, up to 2,000
envelopes and 6 MiB of them each; until then a masked reader is served no
content for it, and the API answers its ID with 404
`evidence-not-available`.

**Check:** `tests/test_masked_client.py` runs every switch through a fake
Ardoq, with DEV as the only environment and with several. It was not run
against a live Ardoq tenant: make the first switch in DEV and compare the
component count before and after. The views were checked on a Databricks SQL
warehouse (`docs/testing.md`), and so were the free-text patterns, every case
of the tests in both forms with a generated corpus of 2,450 texts, on
2026-12-21. `tests/test_masked_runs.py` runs several days of runs that carry
the sync state: a node that leaves and comes back, with every environment
masked and with production; names that read alike through an unmask; a flat
catalogue renamed back; a value of every approved kind that left the tree,
in a kept name, a description and a free-text field; an environment masked
again or added later; a flat item in its grace period when masking starts.
`tests/test_masked_text.py` holds the order in which text loses its
shaped values and its tree's names, and the names found whatever their
capitals, letters and script. `tests/test_masking_departed.py` holds the
record of the names of the masked trees: that only a keyed digest makes a
run of text a name that left, what the record costs in digests, and when an
entry or a source's part is dropped. `tests/test_masking_record_runs.py`
holds what a run does with it: that every text field sent is read, that the
record is written before the first request of a push, and that a record
which is full, unreadable or unwritable withholds the masked push.
The free-text patterns were run again on 2026-12-21 over 125,764 texts, every
character beyond ASCII that is no letter, mark or digit among them, and once
more that day over 132,700, with a word of Chinese, Japanese, Korean, Thai
and fourteen other scripts straight beside each value, with the same result
in SQL as in Python. With the distinguished names, the accounts and the URL
users they were run a fourth time that day over 131,803 texts, 6,000 of them
of the new shapes, and no text differed.

**Rollback:** turn the feature off, as above.

---

## Runbook 35: Lucidchart Designs, the Design Workspace and Ardoq's Native Lucidchart Integration

**When to use:** to have architects draw their C4 designs in Lucidchart, keep
them in an Ardoq workspace apart from what runs and see where the two differ
(ADR 0065); and to switch from the generated Lucid packages of Runbook 25 to
Ardoq's own Lucidchart integration.

Two things work side by side. Ardoq's integration is a feature of Ardoq and
Lucid that people use in their browsers; an operator switches it on and the
sync calls none of it. The sync reads the designs through the Lucidchart
connector of Runbook 25, with its API key from Key Vault as before, and runs on
Databricks like every other source.

| What | Direction | Who does it | Kept current by |
|---|---|---|---|
| Export a viewpoint to a Lucidchart document; link a Lucidchart document to a component | Ardoq to Lucid | Any user, in Ardoq | By hand: export again |
| Import Ardoq components into a Lucid document as data | Ardoq to Lucid | A user, in Lucid | By hand: "Update data source from Ardoq", then "Sync document" |
| Import a picture or a Lucidchart diagram into a Scenario (AI Visual Importer) | Lucid to an Ardoq scenario | An Ardoq administrator | Not kept current: a one-off import, reviewed and merged by hand |
| Read the designs, push them to the design workspace and compare them with what runs | Lucid to Ardoq and Unity Catalog | The sync, each run | The sync |

No path writes a change made in Lucid back to Ardoq's running workspaces, and
Lucid states that its import goes one way. That is intended here: Ardoq's
running workspaces are fed by the sync alone.

**A. Connect Ardoq's native Lucidchart integration (operator, in Ardoq and Lucid)**

1. Confirm the Lucidchart plan is Team or Enterprise; a free plan limits the
   objects of a document. Browsers must allow third-party cookies for the
   embedded Lucid dialogs.
2. Each user connects a Lucid account of their own: in Ardoq, export a
   viewpoint to Lucidchart or link a document to a component, and sign in to
   Lucid in the dialog that opens. The connection then shows in Lucid under
   Apps and Integrations. There is no organisation-wide connection to make, and
   no credential of it to store.
3. Tell users what to expect: only block diagrams from viewpoints can be
   exported; a document the integration creates is private to the user until
   shared in Lucid; every user who can see a component sees the documents
   linked to it.
4. Link documents to components of the running workspaces only by hand, where a
   reader should reach a diagram from a component. The sync writes no such
   link and removes none.

**B. Give Lucid its Ardoq credential (Lucid Enterprise only; optional)**

1. In Ardoq, as an administrator, create a service account under Admin, Access
   control, Service accounts, with read access to the workspaces architects may
   draw from, and generate its API token. It is a credential of Lucid's
   integration, not of the sync: do not put it in the sync's Key Vault settings
   or its parameter file.
2. In Lucid, as an account owner or administrator, open the Data Hub, choose
   Ardoq, and create the credential from the token and the organisation's
   address. Lucid allows one set of credentials.
3. Architects then import components by type and tag, and refresh them with
   "Update data source from Ardoq" followed by "Sync document". Changes made
   in Lucid do not reach Ardoq.

**C. Turn the design workspace on (operator, sync)**

1. Create an Ardoq workspace for the designs in each environment and set
   `ardoq.workspaces.lucidchart` in the bootstrap parameter file. It must be a
   workspace no other source uses, in every environment. If Lucidchart shared
   the default workspace until now, the components it pushed there stay there
   until they are removed (Runbook 17). An existing Lucidchart workspace may
   be reused: the dog-tag references ServiceNow's side held to its shapes are
   deleted by the first run that pushes both trees with the flag on.
2. In that workspace create a numeric reference type named `Designs` and set
   `ardoq.referenceTypes.designRunningLink` to its ID. Without it the designs
   are pushed and compared and no reference is written.
3. Add `design` to `ardoq.readiness.servicenowProducts`, export the blueprint
   and create what it lists for the `lucidchart` workspace (Runbook 29): the
   component types `Context`, `Container`, `Component`, `Code`,
   `DeploymentNode`, `InfrastructureNode`, `Design Consistency` and `Design
   Finding`, the thirteen `Design_*` fields, the reports "Design and Running
   Differences" and "Design Elements and What Runs" and the viewpoint "Design
   to Running". Regenerate and deploy the named values (Runbook 00).
4. Import the C4 design kit once and share it with the architects
   ([start here](architect_operating_guide.md#start-here-the-c4-design-kit)),
   and have them mark their shapes
   ([the conventions](architect_operating_guide.md#drawing-a-design-in-lucidchart))
   and share each design with the integration user of Runbook 25.
5. Turn on `feature.lucidchart_design_workspace.enabled`, with
   `connector.lucidchart.enabled` already on, and run the sync with its
   running sources:
   ```bash
   python -m ardoq_sync.main
   ```
   `[Lucidchart] <n> design elements compared with what runs: ...` gives the
   totals of each kind of difference. Run the readiness audit (Runbook 29).
6. Apply Terraform (Runbook 15): it shares `vw_design_consistency_current`
   and `vw_design_comparison_current` with the readers of the other Gold
   views. Read the second first: its one row says whether the newest batch was
   compared whole, in part or not at all, and how many differences of each
   kind there are in all. No row of differences means agreement only beside a
   row there that says `Compared with every running source`.

The flag is read when the run builds the Lucidchart connector. Switching it
while a run is extracting changes nothing in that run; the next run follows
it.

**D. Retire the generated Lucid packages**

Ardoq's export and Lucid's import now draw what Ardoq holds, which is what
`workspace.lucid` and `products-workspace.lucid` were generated for.

1. Add `--no-lucid` to every call of the diagram command, in CI and in
   Runbooks 7 and 21:
   ```bash
   python -m ardoq_sync.architecture.diagrams <repository> --out <dir> --name "<name>" --no-lucid --check
   ```
2. Delete the checked-in `workspace.lucid` and `products-workspace.lucid`
   files in the same pull request; with `--no-lucid`, `--check` reports one
   that remains as left over. The pull request carries a `No risk impact:`
   line.
3. Stop importing packages (Runbook 25, "Steps to import a generated
   package"). Documents imported earlier stay in Lucid until deleted there.

**E. Bring an older diagram into Ardoq once (optional, Ardoq administrator)**

For a diagram drawn before the conventions, which the sync catalogues and does
not compare. It needs administrator permission and scenarios, and it is an AI
feature: review everything it proposes.

1. In Ardoq, switch the feature on under Preferences, Organizational settings,
   Settings, Features, "Visual Importer".
2. Open the Visual Importer, pick the Lucidchart diagram or upload a PNG, JPEG
   or SVG, and select the workspaces in scope. Select the design workspace, not
   a running workspace, unless the import is meant to propose a change to the
   running model. "Match across workspaces" lets it match components that
   exist elsewhere.
3. Review what it recognised and choose "Import to Scenario". It imports into a
   new scenario only.
4. Review the scenario and merge it by hand, or discard it. A component merged
   into the design workspace that no Lucidchart document holds is an orphan to
   the next sync (Runbook 17), so redraw the design by the conventions if it is
   to stay.

Large diagrams or long prompts may fail, and no re-import is offered. The sync
never starts an import and never reads a scenario.

**If it fails:**
- `LUCIDCHART_ARDOQ_WORKSPACE_ID is not set, so the designs have no workspace
  of their own`, or `... names the workspace <setting> names in <where>`: the
  run stopped before any source was read. Give the designs a workspace of
  their own in the environment named, or turn the flag off.
- `[Lucidchart] The design workspace is also the workspace of <source>`, with
  the audit event `design.workspace.shared`: a source of the run, one declared
  in a mapping file included, shares the workspace. The other sources were
  synced; the designs were not pushed. Move one of the two.
- `Compared in part` on the consistency record: its `Design_Finding_Detail`,
  also logged as `[Lucidchart] <n> design elements compared with what runs:
  ...`, names each cause, and until the cause is gone no element says `Not
  running`:
  - `not read this run: <sources>`: a running source the run is set to read
    was not read. Its read failed, its connector could not be built
    (`connector.discovery.failure`), `--sources` left it out, or a restore of
    its workspace has not finished (`run.restore_pending`, Runbook 3). Fix the
    source, or run it with the others.
  - `held back this run as a read that may be partial: <sources>`: the
    source was read, but the run holds its read back as one that may be
    partial, and Bronze and the canonical model keep what they had. The
    source's warning in the same run says why:
    - a deletion breaker in this run: the catalogue's, or the aligner's,
      which withheld the source's orphans (`orphan deletion withheld`).
      Accept or fix the read (Runbook 17);
    - `Returned no tree, and it could not be confirmed that it holds nothing
      in Ardoq`: the read came back empty while the source still owns
      components in Ardoq, or the run could not tell. Fix the read;
    - `<n> kind(s) could not be listed and nothing kept of them can be
      used`: a kind the source could not list has no earlier read or Bronze
      copy the run can keep. Grant what the kind needs to be listed.

    Nothing the read lacks is called not running, and a binding into the
    source that finds no resource says `Not observable`. The next read that
    is not held back is compared whole.
  - `withheld at an earlier push and not answered: <sources>`: the aligner
    withheld the source's orphans at an earlier push, and no push has
    answered that word since. This run's read may be whole; the comparison
    stays in part, as above, because the components the aligner held back
    may still be gone. With orphan deletion on, the next push that withholds
    nothing answers it. With `feature.aligner_orphan_deletion.enabled` or
    `feature.model_aligner.enabled` off no push answers it: the earlier word
    stands, run after run, until you accept it (`accept_orphans`, Runbook 17)
    or both are on again. Fixing the read alone does not clear it.
  - `<source> kinds not read this run: <kinds>`: the source could not list
    those kinds of resource (`sync.kind.unread`, Runbook 17, "A kind a source
    cannot list"). One kind left unread keeps every comparison `Compared in
    part` for as long as it stays unread, whatever else the run read, since a
    design may name a resource of that kind. The detail names the source and
    the kind; the connector's own warning names the permission that is
    missing. Grant it; the first run that lists the kind compares whole again.
  - Or the read of the designs itself was held back, which the detail says
    (below).
- A `Designs` reference whose description adds `Not read since <day>: the
  source of the component this reaches could not list components of its
  kind, and this reference is kept as it was.`, with the warning
  `Cross-workspace links of type <type> in '<workspace>': <n> kept to
  components of a kind their source could not list this run, and say so.`
  and the audit event `cross_workspace_links.spared` (`workspace_id`,
  `reference_type`, `count`): the running source of the component the
  reference reaches could not list that kind this run, so the run cannot tell
  whether the component is gone. The reference is kept as it was, never
  removed on the word of a partial read, and no new one is made to what the
  source carried forward of the kind. `<day>` is the day the kind was last
  listed, or `an unknown date`. A read that held something its source named
  no type for ("A read held for something of no type", Runbook 17) keeps
  every reference into the source so, whatever the kind of its component,
  and `<day>` is then the day such reads began unless the kind's own is
  known. It clears without an operator once the kind
  is listed whole again, as above: the line goes from a reference the design
  still makes, and a reference whose component that read no longer finds is
  deleted.
- `[Lucidchart] The designs could not be compared with what runs`, with
  `design.comparison.failure`: the designs were pushed without statuses, and
  the consistency record and `vw_design_comparison_current` say `Comparison
  failed`; the differences of the last run were removed, so none passes for
  this run's. The message names the cause.
- A design element bound to a resource that is not there: it is linked to
  nothing and listed as `Designed, not running`; it does not hold back the
  clean-up of other links. Correct its `resource_id`.
- `LUCIDCHART_DESIGN_REFERENCE_TYPE is not a numeric reference type - no
  reference is written`: step C.2.
- `Skipped <n> Lucidchart document(s) that are the C4 design kit itself`: the
  kit is shared with the integration user. Nothing of it was read; stop
  sharing it. A design drawn in a duplicate of the kit is skipped too: move
  its shapes to a document of its own. That Lucid returns the kit's page
  marker after an import is not confirmed against a live account. If it does
  not, this line never appears and a kit shared with the integration user is
  read as some forty design elements that say `No dog-tag or binding`; do not
  share the kit with that user, and stop sharing it if such elements appear.
- A shape that is not compared: read its `Design_Convention_Issues`, or it has
  no `c4_level`.
- Hundreds of `Running, not designed` on the first run are the applications
  nobody has drawn yet; at most 500 of a kind are listed and the totals are on
  the consistency record and in `vw_design_comparison_current`. The
  consistency record and the differences are owned by "Lucidchart design
  consistency", not by Lucidchart: every run that pushes the design tree
  deletes the ones it no longer finds at once, with orphan deletion on or
  off and whether or not the breaker of Runbook 17 withheld the designs' own
  orphans. None counts toward that breaker, which goes on guarding the
  designs themselves. With `feature.model_aligner.enabled` off nothing is
  deleted.
- `[Lucidchart] The deletion breaker tripped; its tree is pushed, but Bronze,
  the canonical model and its links keep what they had`: the read of
  Lucidchart may be partial. The consistency record in Ardoq says `Compared
  in part` and "the read of the designs was held back and may be partial",
  and lists no `Running, not designed` and no `Relationship running, not
  designed`, since a design may only not have been read; what the designs
  that were read prove is still listed. The same holds from the run after
  the aligner withheld the designs' orphans (`orphan deletion withheld`)
  until that is accepted or the designs return. The two Gold views keep the
  last whole batch, which their `batch_id` shows. Accept or fix the read
  (Runbook 17); the next whole read lists every difference again.
- No "Design Consistency" record in the design workspace while the flag is
  on: the last read returned no design, so the records of the earlier
  comparison were deleted and nothing says the designs were compared. The
  designs themselves follow Runbook 17. Share the designs with the
  integration user again; the next read that returns them writes the record.

**Rollback:** turn `feature.lucidchart_design_workspace.enabled` off. The next
sync reads and pushes Lucidchart as before the feature: shapes take the types
they had, the consistency and finding records are no longer in the tree and
are deleted with the tree's orphans after the grace period of Runbook 17
without counting toward its breaker, the `Designs` references are left as
they are,
and the thirteen fields are none of the sync's defaults, so
Ardoq keeps their last values. Both Gold views are empty from the next
Lucidchart batch. To generate the Lucid packages again, drop `--no-lucid` and commit what
the command writes.

---

## Runbook 36: Build the Curated Data With No Ardoq Environment, and Move to Ardoq Later

**When to use:** to run the platform for an organisation that has its sources
and Databricks and no Ardoq tenant, so that the read model and the canonical
model are built and can be queried (ADR 0072); and, later, to give that
deployment an Ardoq environment.

`PUBLISH_TARGET` names where a deployment publishes its model. It is `ardoq`
unless it is set, and a deployment that leaves it alone is not changed by
anything in this runbook. With `none` the sync reads every source, writes
Bronze, publishes the read model and stages for the canonical model as any
deployment does; it builds no Ardoq client, holds no Ardoq address or token and
sends Ardoq nothing. The target is never a fallback: a deployment whose target
is `ardoq` and whose tenant does not answer fails, as before.

| What | With `ardoq` | With `none` |
|---|---|---|
| Ardoq address, token, default workspace, component type | Required at the start | Not read; workspace and type optional |
| Sources read, Bronze, read model, canonical model | Yes | Yes, the same rows |
| Components, references and links pushed | Yes | No |
| Failed or partial read stages nothing; 20% deletion breaker; 7-day grace | Yes | Yes |
| What a run says of Ardoq | Nothing more than before | `publish_target` `none` in every audit event written while a sync or an enrichment runs, `run.failure` included; "Ardoq was not updated" in every evidence envelope the sync signs and in the log. Evidence the canonical job and the drift command sign says nothing of Ardoq under either target |
| Readiness check, workspace backup, restore, purge, deletion, archive, IriusRisk library migration | Yes | Refused with the reason: exit 1 on the command line, 409 `ardoq-publishing-off` from the API, an error from the MCP readiness tool |
| Scheduled cycle | Backup, then sync | "No backup was made", then sync |

**A. Deploy with no Ardoq environment**

1. In the parameter file, set `ardoq.publishTarget` to `none` and leave
   `ardoq.environments` out. `ardoq.workspaces.default` and
   `ardoq.componentTypeId` may be left out too. A file that names `none` and an
   environment is refused: no token is held by a deployment that publishes
   nowhere.
   ```bash
   python scripts/bootstrap_platform.py --config ../dev.parameters.json --dry-run
   ```
   The report's line "Ardoq environments" reads "none: nothing is published to
   Ardoq".
2. Run the bootstrap and apply Terraform as in Runbook 00 and Runbook 15. The
   bootstrap writes the named value `PUBLISH_TARGET` for the sync and
   `publish_target` to `terraform.tfvars`; Terraform gives the API
   `ARDOQ_API_PUBLISH_TARGET`.
3. Check what the sync was given. No Ardoq setting is listed:
   ```bash
   python -m ardoq_sync.main --verify-secrets
   ```
   It prints `Publish target: none (ARDOQ_API_PUBLISH_TARGET must agree)`.
   The API is told the target by a setting of its own, which Terraform sets
   from `publish_target`; step E says how two that differ are found.
4. Run the sync. A workspace setting that is not set reads as `unpublished`,
   or `unpublished-<source>` for a source's own; these name the run's records
   and are the address of nothing.
5. Confirm from the run's own records: every audit event of the run, from
   `run.start` to `run.complete`, carries `publish_target` `none`, the log ends
   with "Ardoq was not updated", and each evidence envelope the sync signed
   holds `"publishTarget": "none"`.

**B. A source lost more than a fifth of a tree at once**

The sync compares each tree with the last Bronze copy of it. When more than
20% of what that copy held as read is missing, it logs the count, audits
`tree.deletion_breaker.tripped`, and Bronze and the canonical model keep what
they had. If the removal is real, accept it as for any deployment
(Runbook 17), with the workspace the source's records are named by:

```bash
python -m ardoq_sync.main --operation accept_orphans \
  --workspace-id unpublished-github --sources GitHub --confirm unpublished-github
```

The next run no longer counts what was accepted, and writes the copy without it.

A read that returns nothing at all is held to the same record. The source is
taken to be gone, and its copy emptied, only when the last copy holds nothing
that is not already found gone or accepted. A resource of a kind the source
could not list this run, and one not read since an earlier run, both count as
held: the run logs "Not built this run", and Bronze and the canonical model
keep what they had.

**B2. The last Bronze copy of a tree cannot be read**

The breaker needs the last copy to count against. When the copy is there and
cannot be read (the file is damaged, holds something other than a list of
records, or holds a record with no `id`), the sync does not take the read for the source's first: it writes
nothing for that source, logs "The last Bronze copy of ... could not be read",
audits `tree.last_copy.unreadable` with the source and the kind of error, and
names the source in the sync state under `aligner_withheld` with
`"copy": "unreadable"`. Every run says so again until an operator answers.

1. Look at the file, `<source>_tree_raw.json` in the raw folder of the store.
   If it can be repaired or restored from the storage account's versions, do
   that; the next run reads it and the entry in the state goes.
2. If it cannot, accept that nothing says what the source held:
   ```bash
   python -m ardoq_sync.main --operation accept_orphans \
     --workspace-id unpublished-github --sources GitHub --confirm unpublished-github
   ```
   The file is kept beside the others as
   `<source>_tree_raw.set-aside-<time>.json` (with `-2`, `-3` after the time
   where one of that second is there already), nothing is deleted or
   written over, the run
   audits `tree.last_copy.set_aside`, and the source's next read is taken as
   its first and written whole. The breaker has nothing to hold that one read
   to, so check the count the run logs for the source against the source.

**C. Move the deployment to Ardoq**

1. Set up the tenant from the blueprint and check it (Runbook 29); store each
   environment's token in Key Vault.
2. In the parameter file, set `ardoq.publishTarget` to `ardoq`, or remove it,
   and give `ardoq.environments`, `ardoq.workspaces` and
   `ardoq.componentTypeId`. Run the bootstrap and apply Terraform. The
   bootstrap writes the named value `PUBLISH_TARGET` and `publish_target` in
   `terraform.tfvars` on every run, `ardoq` where the file names no target, so
   a `none` written earlier does not stay behind.
3. Start the sync state over. The state of a deployment with no target records
   nothing as pushed, so the sync refuses to go on from it:
   ```bash
   python -m ardoq_sync.main --adopt-publish-target ardoq
   ```
   The word must be the target `PUBLISH_TARGET` is now set to. The state and
   the catalogues are emptied; the record of the archives made is kept. The run
   audits `sync.publish_target.adopted`. A state in which the target now set
   has already recorded something is left as it is, and the command says so:
   it is no way to reset a deployment in use.
4. Run the sync. Every item is new to it, so the first run pushes everything,
   PROD first; lower environments follow only after PROD succeeds.

**D. The other way**

A deployment that stops publishing to Ardoq sets `ardoq.publishTarget` to
`none`, removes `ardoq.environments`, applies, and runs
`python -m ardoq_sync.main --adopt-publish-target none`. Nothing in Ardoq is
changed or removed by it; what Ardoq holds stays as the last push left it.

**Round trip: `ardoq`, then `none`, then `ardoq` again**

Each move starts the state over, so the second move back does not remember
the first stay. What the first state knew and the new one does not:

- the deletions of catalogue items that were buffered and not yet sent;
- the orphan marks and their grace periods, and what a breaker held back;
- which components the sync created, by the names it gave them.

The first run after the return is a full push into a workspace that already
holds components, and matches them as any push does. What a source stopped
holding while the deployment published nowhere is still in Ardoq: the aligner
finds the tree components among them as orphans of their source, marks them,
and deletes them after the grace period, or holds them back if they are more
than 20% of the source (Runbook 17). The catalogue items among them are not
found, because the new catalogue never held them. After the return:

1. Run the sync, then `python -m ardoq_sync.main --operation ardoq_readiness`.
2. Read the run's orphan report and accept or investigate what it holds back.
3. For the flat catalogues, compare the workspace with the catalogue's Gold
   view and remove by hand, in Ardoq, the items the source no longer holds.

**E. The sync and the API must name the same target**

The sync reads `PUBLISH_TARGET` from API Management; the API and the MCP
server read `ARDOQ_API_PUBLISH_TARGET` from their own deployment, set by
Terraform from `publish_target`. The bootstrap writes both from one
parameter, so they differ only when one was changed by hand or one of the two
applies was not run.

- The sync is `none` and the API is `ardoq`: the API accepts an operation done
  in Ardoq and starts the job; the sync refuses it, logs "the two are set
  differently" and audits `sync.publish_target.disagreement` with the
  operation and the request. Nothing was sent to Ardoq.
- The sync is `ardoq` and the API is `none`: the API answers 409
  `ardoq-publishing-off`, whose reason names `ARDOQ_API_PUBLISH_TARGET`, for
  operations the sync would carry out, and the sync cannot know. The API logs
  a warning at its start that names both settings.

To check, compare the line `Publish target:` of `--verify-secrets` with
`publish_target` in `terraform.tfvars`, and apply whichever was left behind.

**Troubleshooting:**

- "The sync state was written while this deployment published to Ardoq" or
  "was written with PUBLISH_TARGET none": the setting was changed and step C.3
  or D was not run. Nothing was read and nothing was sent. A backup, restore,
  purge, deletion, archive, migration and readiness check refuse the same
  way, before a client is built, and a reset of the state keeps the mark.
- "The confirmation of --adopt-publish-target must be the target
  PUBLISH_TARGET is set to": change the setting first, then run the command
  with that word.
- "PUBLISH_TARGET must be one of ardoq, none": the value is misspelt. A
  misspelt value never selects either target.
- The sync state file was deleted by hand and the next run finds nothing new:
  the catalogues were left behind. Run `--adopt-publish-target` for the target
  in use before the next run: a state that records nothing is started over
  with its catalogues. Once a run has written to the state the command leaves
  it alone, and that is when "nothing new" is seen. Then stop the job, move
  the state file the run wrote out of the store again, and run
  `--adopt-publish-target` for the target in use before the next run: with no
  state file the state records nothing, so the command empties the catalogues
  and starts it over. What the state held (grace periods, orphan marks, what
  a breaker held back) is lost with it, as it was when the file was first
  deleted.
- "The last Bronze copy of ... could not be read": step B2.
- "the two are set differently", or a 409 `ardoq-publishing-off` from the API
  of a deployment that publishes to Ardoq: step E.
- "Environment masking is switched on for this deployment and its read model
  is not masked": with no Ardoq environment the read model's masking settings
  declare whether the deployment is masked. Set them (Runbook 34), or switch
  the flag off.

**Rollback:** the setting is the whole switch. A deployment returned to
`ardoq` follows C; one returned to `none` follows D.

---

## Runbook 37: Read the Observed Connections of Cloud Workloads

**When to use:** to show which Azure application, or which virtual machine of
Azure, AWS, Google Cloud or Oracle Cloud, was seen to call what, beside the flows that are recorded, from logs
the organisation already collects
([ADR 0080](adr/0080-read-observed-connections-from-logs-already-collected.md),
[ADR 0087](adr/0087-read-every-cloud-for-the-same-facts.md)).
Off, nothing is asked. The platform never switches a log on: where a log does
not exist yet, its owner decides, with its cost, and this runbook waits.

**What each log must be:**

| Cloud | Log | It must be |
|---|---|---|
| Azure | Application telemetry | A workspace-based Application Insights resource; its workspace holds `AppDependencies` and `AppRequests` |
| Azure | Network traffic | Virtual network flow logs with traffic analytics; its workspace holds `NTANetAnalytics` |
| AWS | VPC flow logs | Of the default format, to CloudWatch Logs, in a log group of the Standard class. A custom format, Amazon S3 and the Infrequent Access class are not read |
| Google Cloud | VPC Flow Logs | With their metadata, in a log bucket upgraded to Observability Analytics and linked to a BigQuery dataset. A dataset filled by a log sink is not read |
| Oracle Cloud | VCN flow logs | In a log of the Logging service. It answers for at most 14 days |

**Prerequisites, by the owner of each log:**

1. Azure: assign the engine's identity **Log Analytics Data Reader** on each
   workspace, and on nothing wider. A condition can narrow it to the tables
   `AppDependencies`, `AppRequests` and `NTANetAnalytics`.
2. AWS: add the statements `FlowLogQuery` and `FlowLogInterfaces` of
   `examples/sample-estate/aws/reader-policy.json` to the reader's policy, with
   the resource of the first narrowed to the log groups named. They hold
   `logs:StartQuery`, `logs:GetQueryResults`, `logs:StopQuery` and
   `ec2:DescribeNetworkInterfaces`: each reads, or ends a query of the reader's
   own.
3. Google Cloud: grant the source's service account `roles/bigquery.jobUser` on
   its project and `roles/bigquery.dataViewer` on each linked dataset, and enable
   the BigQuery API in the project.
4. Oracle Cloud: add `Allow group <group> to read log-content in compartment
   <compartment>` for the logs named.

**Turning it on:**

1. Name the logs: `AZURE_TELEMETRY_WORKSPACE_IDS` and
   `AZURE_TRAFFIC_WORKSPACE_IDS` with the workspace GUIDs, and
   `AWS_FLOW_LOG_GROUPS` with `name` or `region:name`, `GCP_FLOW_LOG_DATASETS`
   with `project.dataset` and `OCI_FLOW_LOGS` with the OCIDs of
   `compartment/log group/log` (`sources.cloudConnections`,
   `sources.aws.flowLogGroups`, `sources.gcp.flowLogDatasets` and
   `sources.oci.flowLogs` of the bootstrap parameters). Name a workspace in the list of a table it holds only: one that
   does not hold it is reported as a gap.
2. Leave `CLOUD_CONNECTIONS_WINDOW_HOURS` at 24, or set whole days up to 720. A
   longer window finds what runs weekly; CloudWatch Logs Insights and BigQuery are
   billed by the data each run scans.
3. Turn on `feature.cloud_observed_connections.enabled` and run the sync and
   the canonical job.
4. Read how each workload stands:

   ```sql
   SELECT comparison, count(*) FROM vw_application_data_flows_current GROUP BY comparison;
   SELECT observation_status, count(*) FROM vw_application_flow_coverage_current
   GROUP BY observation_status;
   ```

**What a workload says, and what to do:**

| It says | Do |
|---|---|
| `Reported` | Nothing. Only now does no connection mean that none was seen, within the window |
| `Partly read: ...` | Read the reason: other connections may be missing, and in AWS a row can in rare cases run the wrong way (below). A cut at 200 destinations keeps the most seen |
| `... more than 5000 pairs ...` | The most seen are kept. In AWS one busy service on a port of 32768 or above behind a load balancer can use up the pairs of its log group, so that other instances lose theirs. Give each VPC a log group of its own, or shorten the window |
| `... the log holds no accepted traffic of it` | AWS: the flow log may record refused traffic alone. Set it to all or accepted traffic, or name the group that holds the accepted. An instance without any TCP or UDP traffic says this too |
| `... it was seen from the other end alone ...` | Something called it. Switch on, or name, the log of its own traffic |
| `... does not say which end called` | AWS: usual where something is called on a port of 512 or above, such as 8080 or 5432, by a load balancer, through a NAT gateway, by a function or from the internet, whose own ports begin at 1024; also a service above 32768, and time kept from port 123 to 123. Nothing to repair; ask the application's owner about it |
| `... not known to hold a whole day of it` | The log is new or keeps less than a day, or the workload has had no traffic but lately |
| `... the flow log skipped some of its records` | AWS could not capture some traffic in the window |
| `... over IPv6 ...`, `... outside the private ranges ...` | AWS: calls the reader leaves out. They are in the log itself |
| `... of addresses it does not hold now`, `... attached to it within the window` | AWS: an address or an interface moved. It settles once the window is past the change |
| `... one of its network interfaces has no record ...` | AWS: switch the flow log on for the subnet or VPC of that interface |
| `Not reported` | The logs do not show it. Ask whether logging is on for it; it is no finding that it calls nothing |
| `Not read: permission ... is refused` | The grant above is missing on that workspace or log group |
| `Not read: a workspace holds no ... table or refused the query` | The workspace is in the wrong list, or the log was never on |
| `Not read: a workspace holds no allowed flow ...`, `... no call of a server ...` | The table is there and empty for the window: the log is new or its workloads are quiet |
| `Not read: a log group was not found` | The name or its region is wrong |
| `Not read: a log group holds no flow log record of the default format ...` | A custom format, the Infrequent Access class, or a window with no traffic |
| `... leave out the instance that logged them` | Google Cloud: switch the metadata of the subnet's flow log on |
| `Not read: BigQuery refused the query of a dataset` | Google Cloud: the log line names the code. A quota that is used up and an interface that is not enabled are refused so |
| `Not read: a network interface is in a subnet that is not listed ...` | Oracle Cloud: give the reader the compartment of that subnet. Until then nothing of the region is tied |
| `... one network interface alone ...` | Google Cloud: the instance has several interfaces and the log is of a subnet. Check that each subnet is logged; the state stays, since no record says so |
| `Not read: the window of a dataset holds more than a query may scan` | Google Cloud: shorten the window, or link a bucket that holds flow logs alone |
| `Not read: a log was not found or may not be read` | Oracle Cloud gives one answer for both: check the OCIDs and the grant |
| `Not read: no flow log group is named for the region` | Name the group of that region, or accept the gap |
| `Not read: no answer came ...`, `the time to read the logs ran out` | Shorten the window or name fewer logs |

A log that fails never fails the source: its inventory is read and pushed as
before.

**What is not a mistake.** A row that ends at `Unidentified target` shows a host
name that no provider states of exactly one record, or only the kind of the
call. A database, a storage account or a web app that is called by the name its
cloud gives it ends at its record, with `Stated host name` (ADR 0083); one called
by a custom domain or a bare service name does not. One that ends at `Unidentified
address` went to an address no record, or more than one, holds, or whose holder
in the cloud could not be settled, as behind a NAT gateway or a load balancer.
No flow log of AWS, Google Cloud or Oracle Cloud says who opened a connection, so
only a record from a port of 32768 or above to a lower one, or from a port of
1024 or above to one below 512, is read as a call;
a public address is kept only where it was called on a port below 1024. A
service on a port of 32768 or above that was reached from one lower port alone,
or several of one instance that one address reached from at most 20, can be read
as the caller of those ports: a row to an odd port of a load balancer or another
caller is that. A connection opened from a port below 512 is read the wrong way
round too: the data connection of FTP in active mode, which the server opens
from port 20, shows as the client calling the server on port 20. An
instance started within the window is not tied to its address in that window.
Application services that share one Application Insights component are one
caller.

A row is an attempt that the caller's side allowed. It does not say that the
other end took the call, and a call of an application that failed is a row too.
The number of observations is no volume.

**Rollback:** turn the flag off. No log is asked from the next run on, the three
fields are gone from the newest batch and so from the views, and the coverage
says `Not read` again. Remove the grants afterwards. Nothing in Ardoq changes
either way.

## Runbook 38: Read the Libraries of GitHub Repositories

**When to use:** to show the libraries of an application's repositories with
their versions, in any language GitHub's dependency graph supports, among them
Python, Java, .NET, Go and JavaScript
([ADR 0082](adr/0082-read-the-libraries-of-a-repository-from-the-report-github-makes.md)).
Off, the views list what a `package.json` names, without a version.

**Prerequisites:**

1. The token of the GitHub source may read the contents of the repositories
   ("Contents: read" of a fine-grained token). Reading `package.json` needs the
   same.
2. The dependency graph is on for the repositories. It is a setting of the
   repository or the organisation on GitHub; its owner decides. The platform
   switches nothing on.
3. The network of the engine lets HTTPS out to `api.github.com` and to
   `dgpproduction.blob.core.windows.net`, where GitHub keeps the files. GitHub
   documents no name for that host; this is the one its answers led to on
   2026-12-27. If GitHub moves the files, no run fails: every repository says
   `Not available` with the reason in the table below, and the log has one
   warning with their number.

**Turning it on:**

1. Turn on `feature.github_dependency_reports.enabled` and run the sync and the
   canonical job. The reports are read last, four repositories at once. After 30
   minutes none is asked for any more; an answer that is slow to arrive then may
   take longer. 100 reports a minute were allowed when this was written.
2. Read how each repository stands:

   ```sql
   SELECT dependency_status, dependency_status_reason, count(DISTINCT repository) AS repositories
   FROM vw_application_repositories_current
   GROUP BY dependency_status, dependency_status_reason;
   ```

**What a repository says, and what to do:**

| It says | Do |
|---|---|
| `Read` | Nothing. The report was read whole; what GitHub's graph does not support is not in it, and the reason beside the word says so. For a language without a library, such as Java built with Gradle, look whether the build submits its dependencies to GitHub |
| `Read`: GitHub could not resolve the exact version of some libraries | Nothing is wrong: the repository pins none, and the range it asks for is shown or no version |
| `Partly read`: a number of libraries are listed | Nothing is wrong: a record holds about 1,400, the nearest to the repository first. Open the repository's dependency graph on GitHub for the rest |
| `Partly read`: packages or versions could not be read | Compare with the repository's dependency graph on GitHub |
| `Not available`: GitHub holds no dependency graph for the repository, or does not show the token its contents | Switch the graph on, or give the token the repository. GitHub gives one answer for both |
| `Not permitted` | The token is refused: check its permission and the organisation's approval of it |
| `Not available`: GitHub answers for the repository at another address | It was renamed while the run went on; the next run reads it by its new name |
| `Not available`: GitHub allows no more requests, the requests the token has left are kept for its other readers, or the time ran out | Give the source a token of its own, or run it when nothing else uses it |
| `Not available`: GitHub names a host for the report that is not the known one | GitHub moved the files. Look at the new host, and change `REPORT_HOST` in `src/ardoq_sync/connectors/github_dependencies.py` by a reviewed change. Do not widen it to a pattern |
| `Not available`: the file could not be fetched, or GitHub gave no answer | The network of the engine, or an outage. Run again |
| `Not read` | The flag is off, the code host was not read in the newest run, or the organisation that was read shows no such repository. With the flag off the build coverage has no area `libraries` |

A repository that cannot be read fails nothing and changes nothing of another.

**What is not a mistake.** `Direct or not placed` is what GitHub's report says
of a library it hangs on the repository, a line of a pinned list among them. A
version such as `>= 2.5` is what a repository asks for where it pins none. No
vulnerability is shown here: they come from Dependabot.

**Rollback:** turn the flag off. No report is asked for from the next run on, the
fields are gone from the newest batch and so from the views, and each repository
says `Not read` again. Nothing in Ardoq changes either way.

## Runbook 39: Read the Architecture Decisions of ServiceNow

**When to use:** to show which architecture decisions govern an application, in
its review pack and in Ardoq
([ADR 0084](adr/0084-show-the-decisions-that-govern-an-application.md)). The
decisions stay in ServiceNow Enterprise Architecture: the platform shows the
title, the states and versions, the owner, what a decision governs and the
address that opens it, never what it says, and it writes nothing there.

**Prerequisites:**

1. The account of the ServiceNow source holds the role `sn_apm.apm_read`, the
   reader's role the access rules of the three tables name. The role is not
   enough for every decision: ServiceNow also asks of each document who may read
   it, by its owner, its reviewers and how it is shared. Share the decisions with
   the account as they are shared with the architects who read them.
2. You know how the instance marks a decision. ServiceNow keeps decisions,
   diagrams, standards and reference models in one table, and the mark differs
   from one instance to the next. Ask whoever administers Enterprise
   Architecture, or open one artifact that is a decision and look for the column
   that tells it from a diagram: its category, or the template or type of its
   version.

**Turning it on:**

1. Set `SERVICENOW_DECISION_MARKER`, or `sources.servicenow.decisionMarker` in the
   parameter file of the bootstrap, to that column and its value:

   | The mark is | Set |
   |---|---|
   | The category of the artifact, by its name | `artifact:architectural_category.name=Architecture Decision` |
   | A column of the version, such as one your instance added | `version:u_type=ADR` |

   One column alone, by its value or by what ServiceNow displays, whatever its
   case. A column that holds what a decision says, such as a description, a note,
   a comment or an address of a file, is refused.
2. If decisions are opened somewhere other than the record's form, set
   `SERVICENOW_DECISION_PATH` to that path with `{sys_id}` in the place of the ID.
3. In Ardoq, add the component type "Architecture Decision", its seven fields and
   the reference type `Governs` to the ServiceNow workspace, as the readiness
   audit lists them with the product `decisions` (Runbook 29).
4. Turn on `feature.servicenow_architecture_decisions.enabled` and run the sync
   and the canonical job.
5. Read whether the decisions were read, and compare the number with ServiceNow:

   ```sql
   SELECT coverage_status, not_read, count(*) AS applications
   FROM vw_application_review_coverage_current
   WHERE review_area = 'decisions'
   GROUP BY coverage_status, not_read;

   SELECT count(DISTINCT decision_enterprise_entity_id) AS decisions
   FROM vw_application_decisions_current
   WHERE source_system = 'ServiceNow';
   ```

**The decisions are `Not read`. What to do:** the log of the source has a
warning, and two where rows were held back from the account; each application of
the source holds the reason in `architecture_decisions_reason`.

| It says | Do |
|---|---|
| `SERVICENOW_DECISION_MARKER is not set` | Set it. Until then nothing is asked for |
| `No row has the column ...` | The column is not one of that table, or the account may not read it. Check its name, and whether it is the artifact's or the version's |
| `No artifact carries the value ...` | The value is misspelt, the category was renamed, or no decision is written yet. Nothing is taken out of Ardoq meanwhile. Open one decision in ServiceNow and copy the value from it |
| `The instance has no table ...` | Enterprise Architecture is not installed, or is a release without these tables. Turn the flag off |
| `The table ... answered no row: it is empty, or the account may not read it` | Give the account the role. Where the table is empty in ServiceNow too, nothing can be shown |
| `Not every row of the table ... is known to have been given` | ServiceNow counts more rows than it gave, or gave no count: the log says which. The decisions it gave are shown, and an application with one says `Partly answered`. Any document held back counts, a diagram among them, since nothing says what it is. The log says at least how many are missing. Compare the list an administrator sees with the one the account sees, and share the missing documents with the account. Until all are shared no decision and no reference is taken out of Ardoq: a decision that was deleted stays there, and one that got a new title may be there twice. A decision whose standing the missing versions leave in doubt is `Not reported` in the views and keeps in Ardoq the state and version it had. One whose approved version was given is written as read, so a newer version that is held back is no longer shown beside it |

Any other refusal, a 403 among them, fails the ServiceNow source as it does for
every table.

**What is not a mistake.** A decision `Not reported` is one whose approved version
the instance did not return, or one that names no approved version while versions
are held back from the account. `targets_not_found` counts what a decision is
related to that the run did not read, such as a class of configuration item that
is not in `SERVICENOW_CI_CLASSES`. In a masked deployment a reader outside the
unmasked group reads that number and an empty `targets_not_found_list`, and the
name of a design's decision file as it is written: put no host name in one. The
decision files of a design are shown whatever the flag says.

**Rollback:** turn the flag off. Nothing is asked for from the next run on, and
the area `decisions` says `Not read`, or `Partly answered` where a design holds
one. The components in Ardoq are marked and then deleted as every component a
source no longer gives; to remove them at once, delete them in the workspace.

**Not proven:** read as shipped from a ServiceNow developer instance with sample
decisions made for the test ([the test guide](testing.md#live-runs)). Not proven
are how your instance marks a decision, the address of the Enterprise
Architecture Workspace, and the type, its fields and its reference in an Ardoq
tenant.

## Runbook 40: Show One Component for Each Real Thing

**When to use:** when a machine that a cloud, Ansible and ServiceNow all hold
should be one component in Ardoq instead of three
([ADR 0086](adr/0086-one-component-for-each-real-thing.md)). One of the
components that exist stays and is given the values of the merged record; the
others go after seven days.

**Prerequisites:**

1. `feature.canonical_data_model.enabled` is on, and the canonical tasks have
   finished a batch in the last three days.
2. The two text fields `Merged_From` and `Merged_Value_Sources` are in the models
   of the Azure, AWS, Google Cloud, OCI, VMware, Ansible and ServiceNow workspaces
   you use, on the component types of what they hold. The readiness audit lists
   them with the product `merged_record` (Runbook 29).
3. `feature.aligner_orphan_deletion.enabled` and `feature.model_aligner.enabled` are
   on, as they are by default. With either off nothing is deleted and the duplicates
   stay.
4. You have a backup of the Ardoq environment (Runbook 3): the field values and
   tags people added to a duplicate are deleted with it.

**See first what would change.** Nothing is sent to Ardoq by this. In the Gold
schema, list each record that would stand behind the component of another:

```sql
WITH placed AS (
  SELECT enterprise_entity_id, source_system, source_record_id, match_rule,
         CASE source_system
           WHEN 'Azure' THEN 1 WHEN 'AWS' THEN 2 WHEN 'GCP' THEN 3 WHEN 'OCI' THEN 4
           WHEN 'VMware' THEN 5 WHEN 'Ansible' THEN 6 WHEN 'ServiceNow' THEN 7
         END AS place
  FROM vw_entity_records_current
), ranked AS (
  SELECT enterprise_entity_id, source_system, source_record_id, match_rule,
         row_number() OVER (
           PARTITION BY enterprise_entity_id ORDER BY place, source_record_id
         ) AS turn
  FROM placed
  WHERE place IS NOT NULL
)
SELECT e.canonical_name, e.entity_type,
       home.source_system AS home_source, home.source_record_id AS home_record,
       folded.source_system AS folded_source, folded.source_record_id AS folded_record,
       folded.match_rule
FROM ranked folded
JOIN ranked home
  ON home.enterprise_entity_id = folded.enterprise_entity_id AND home.turn = 1
JOIN vw_canonical_entity_current e
  ON e.enterprise_entity_id = folded.enterprise_entity_id
WHERE folded.turn > 1
ORDER BY e.canonical_name, folded_source, folded_record
```

Read the rows whose `match_rule` is `EXACT_CLEANSED_NAME_TYPE` with most care:
two things with one name and one type are one thing to that rule. Take a wrong
match apart with an exclusion (Runbook 19) before you go on. A record that holds
others in its source's tree is in the list and stays a component all the same.

**Turning it on:**

1. Turn on `feature.merged_record.enabled` and run the sync.
2. Read the line `Merged records:` of the log, or the audit event
   `merged_records.applied`: how many records stand behind another source's
   component, how many wait, how many stay components for now, how many homes
   moved and how many duplicates are kept.
3. Expect the deletion breaker to trip on that first run, for ServiceNow and
   Ansible above all: it holds back every deletion when more than a fifth of a
   source's components go missing at once. Check the list above again, then accept
   them for each source the breaker names, with `--operation accept_orphans`
   (Runbook 17). Do it the same day. Until you do, the breaker trips on every run,
   that source's links to other workspaces are not brought up to date, and the
   canonical model gets no new batch of it, so its merged values grow old. Its
   components are still pushed.
4. Wait seven days from the day you accepted. The duplicates carry the mark of
   every orphan meanwhile.
5. Move the links people drew to a duplicate. The log names each duplicate that is
   due and is kept, with the environments that keep it. Once the link is on the
   other component the duplicate goes with the next run. One is also kept where
   the component that stands for it is not there: look for a push that failed in
   that environment.

**What it says, and what to do:**

| It says | Do |
|---|---|
| `The merged record is not used in this run` | The reason follows: no batch is finished, the last one is older than three days, or one was finished while it was read. Run the canonical job. Until then what was folded stays so and nothing else is |
| `What Ardoq holds of it could not be read` | Nothing. The components of that source take in no other record until it can be |
| `has no reference type of the name` | Add the reference type to the named workspace. The reference is not made until then |
| `cannot be read: each component that is due to be deleted is judged as a duplicate` | Nothing. A part of the sync state was damaged. The run takes it up again and keeps what a person linked |
| `did not settle in time` | The canonical job is behind the sync by more than three runs. The records are pushed as components of their own and are folded once they are matched |

**Rollback:** turn the flag off. Each source's component is pushed again from the
next run on, and the fields the shared component was given are emptied. A
duplicate that was deleted is a new component when it comes back: links, field
values and tags people had added to it do not come with it.

**Not proven:** nothing of this ran against an Ardoq tenant. Try it first in an
environment that is not production.

## Runbook 41: Read the Calls of Kubernetes Workloads from Datadog

**When to use:** to show what the applications on your clusters were seen to
call, where Datadog APM already traces them
([ADR 0089](adr/0089-read-the-calls-of-kubernetes-workloads-from-datadog.md)).
Off, nothing is asked. A cluster on any cloud, or one you run yourself, is read
the same way. The platform installs nothing and changes nothing in Datadog.

**The endpoint is a public beta of Datadog.** Nothing of this has run against a
live organisation. Try it first in an environment that is not production. Once
Datadog makes the endpoint generally available and supported, the reader has to
be rebuilt where needed and tested again.

**Ask of the platform team:**

1. Which Datadog organisation, on which site, each cluster reports to.
2. For each organisation, a service access token with the one scope `apm_read`,
   and the date it ends.
3. On each workload and its pod template, the labels `tags.datadoghq.com/service`
   and `tags.datadoghq.com/env`. Where the Datadog agent of a cluster sets one
   environment for all of it, its name is enough.
4. The dog-tag on each workload or its namespace, as for every source.

**Turning it on:**

1. Write the organisations to Key Vault as one secret, a JSON array:

   ```json
   [
     {
       "name": "europe",
       "site": "datadoghq.eu",
       "token": "<service access token>",
       "clusters": [
         {"name": "shop-prod"},
         {"name": "shop-test", "environment": "test"}
       ]
     }
   ]
   ```

   A cluster has the name it has in `KUBERNETES_CLUSTERS` and stands in one
   organisation. State an `environment` only where the whole cluster has one.
   Name the secret in `sources.kubernetes.datadogOrganisations` of the bootstrap
   parameters, which gives the job `DATADOG_ORGANISATIONS`.
2. Let the job's network reach `api.<site>` over `https` for each site.
3. Turn on `feature.datadog_observed_connections.enabled` and run the sync and
   the canonical job. `CLOUD_CONNECTIONS_WINDOW_HOURS` is the window here too: a
   request is made for each day of it and each environment.
4. List the workloads whose labels are missing or wrong, by application, for the
   platform team. The table is in the cleansed silver schema:

   ```sql
   SELECT coalesce(get_json_object(attributes_json, '$.extra_fields.dog_tag_apm'),
                   'No dog-tag') AS application,
          source_record_id AS workload,
          get_json_object(attributes_json, '$.extra_fields.observed_connection_status') AS says
   FROM kubernetes_clean
   WHERE _ingest_batch_id = (SELECT max(_ingest_batch_id) FROM kubernetes_clean)
     AND get_json_object(attributes_json, '$.extra_fields.observed_connection_status')
         LIKE 'Not read: it states%'
   ORDER BY application, workload;
   ```

**What a workload says, and what to do:**

| It says | Do |
|---|---|
| `Reported` | Nothing. No connection now means that Datadog saw none within the window |
| `Not read: it states no Datadog service` | Set the service label on the workload and its pod template |
| `Not read: it states no Datadog environment` | Set the environment label, or state the environment of the cluster in the setting |
| `Not read: it states its Datadog service or environment for one container alone` | Set the label for the whole workload |
| `Not read: it takes its Datadog service or environment from elsewhere` | A variable refers to a config map, a secret or another variable. State the value in the label |
| `Not read: it states more than one Datadog service or environment` | Its labels, its pod template or its variables disagree. Make them one |
| `Not read: it states a Datadog service or environment that Datadog would write otherwise` | Use lower-case letters, digits and `_`, `-`, `:`, `.` or `/`, with no underscore at either end and no two in a row; at most 100 characters for the service and 196 for the environment |
| `Not read: its Datadog service is stated by workloads that are not known to be of one application` | Give each application a service name of its own, or add the dog-tag that is missing |
| `Not read: no Datadog organisation is named for its cluster` | Add the cluster to its organisation in the setting, or accept the gap |
| `... more than 10 Datadog environments are stated ...` | Those most workloads state are read. Correct environments that are misspelt |
| `Partly read: ... lists its service without a call ...` | It may call nothing, or may send no traces. Ask its owner |
| `Partly read: ... seen only where another called it` | It sends no traces. Trace it, or accept the gap |
| `Not reported` | Datadog does not list the service. Check that the workload is traced and that the label is the name Datadog shows |
| `Partly read: more than 200 destinations were seen ...` | Those with a record are kept first. Ask whether the service is one application |
| `... Datadog refused the token or its scope` | The token has ended, was revoked or lacks `apm_read` |
| `... Datadog allows no more questions now` | Something else uses the rate of the organisation. Shorten the window |
| `... Datadog refused the question for a day` | The window may be longer than Datadog answers for. Shorten it |
| `... gave no answer ...`, `... the time to ask Datadog ran out` | The next run asks again. Shorten the window if it stays |
| `... gave an answer for a day that is larger than the platform reads` | One environment holds very many services. Ask Datadog's administrators whether it can be split |
| `... gave an answer for a day that cannot be read` | The endpoint may have changed. Turn the flag off and raise a defect |

Datadog failing never fails the source: the clusters are read and pushed as
before.

**What is not a mistake:**

- `observation_note` says that several workloads state one service. Datadog does
  not tell them apart, so each has the calls of all.
- `observation_note` says that the service called was not seen calling, so it may be
  a store or a queue of that name. Datadog lists databases and queues as services
  too. Compare with Datadog's own page before you act on such a row.
- The number of observations is empty. Datadog gives none.
- A row that ends at `Unidentified target` shows a service no workload you read
  states, or no name where Datadog withheld an address.
- An application that said `Reported` can now say `Partly reported`, because one of
  its workloads is not labelled.

**What the platform cannot see:** a workload in an excluded namespace, on a cluster
that is not listed or that no organisation is named for, or a pod made by hand may
state the same service name. Its calls then show on the workloads that are read,
without a note. Name such a workload differently. A service or an environment that
a container takes with `envFrom` is not seen either: state it in the label.

**Rotating a token:** make the new one, write the whole secret again and delete the
old one after the next run.

**Rollback:** turn the flag off. Datadog is not asked from the next run on and the
coverage says that nobody looked. Revoke the tokens. Nothing in Ardoq changes
either way.
