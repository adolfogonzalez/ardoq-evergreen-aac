# 0010. Provision the sync job and the API with Terraform, and run the API on AKS

- **Status:** Accepted
- **Date:** 2026-11-02
- **Amends:** [0009](0009-run-api-operations-as-a-databricks-job.md), whose Runbook 15 set the job up by hand

## Context

ADR 0009 made the Databricks sync job the lock shared by the schedule and the
API, but left its set-up to a runbook. That set-up is where the lock can be
lost: a job created with more than one concurrent run, a permission broader
than `CAN_MANAGE_RUN`, or an `ardoq-sync --continuous` process left running
beside the job. EA-802 asks for the API's hosting to be provisioned as code.

The API runs on AKS. Its jobs and idempotency records need Redis shared by
every replica. Azure Cache for Redis has been closed to new customers since
April 2026; Azure Managed Redis replaces it and authenticates with Entra ID.

## Decision

- **One Terraform root module** in `infra/terraform/` creates, per
  environment:
  - the sync job: one concurrent run, queueing, the 00/06/12/18 UTC schedule,
    the five job parameters, a single-node job cluster running the wheel as the
    sync's service principal;
  - the API's managed identity, federated to its AKS service account, and its
    Databricks service principal with only `CAN_MANAGE_RUN` on the job,
    `CAN_USE` on a SQL warehouse of its own, and `USE CATALOG`, `USE SCHEMA` and
    `SELECT` on the three consumer views;
  - Azure Managed Redis with access keys disabled, public network access off and
    a private endpoint, and an access policy for the API's identity;
  - the API's namespace, service account, configuration, deployment, service,
    ingress, disruption budget and network policy;
  - the API in API Management: Entra ID token validation for the API's
    audience and a per-caller rate limit keyed on the token's subject, in front
    of GET and POST only.
- **The app registration stays a prerequisite.** Creating it needs directory
  privileges a deployment pipeline rarely has, so Terraform takes its
  Application ID URI as `api_jwt_audience` and derives the issuer and signing
  keys from the tenant.
- **No stored credential for the API.** It reaches Databricks and Redis with its
  workload identity (`ARDOQ_API_REDIS_AUTH=entra`, through `redis-entraid`).
  The sync's client secret stays in a Databricks secret scope that the job
  cluster reads; Terraform only names it.
- **Authoritative where Terraform owns the object, additive where it does not.**
  `databricks_permissions` replaces an object's access list, so it is used only
  on the job and on the API's own warehouse, and keeps an admin group on both.
  Unity Catalog access uses `databricks_grant`, which leaves other grants alone.
- **The schedule changes hands in APIM.** Terraform sets the named value
  `SYNC_SCHEDULE_OWNER` to `databricks`. `ardoq-sync --continuous` reads it
  before every cycle and stops, auditing `scheduler.continuous.refused`.
- **Restricted pods.** The namespace enforces the `restricted` Pod Security
  Standard. Pods run as UID 10001 with a read-only root filesystem and no
  capabilities, take traffic only from the ingress controller's namespace, and
  use an image pinned by digest.
- **Acceptance as a command.** `ardoq-sync-acceptance` checks a deployed API end
  to end (Runbook 15, step 7).
- **CI formats and validates** the module against its locked providers, with no
  backend and no credentials.

## Consequences

- Terraform state holds the cursor-signing key. The backend must be an
  access-restricted, encrypted Azure Storage container.
- The views must exist before the first apply: the grants fail on a missing
  view. Runbook 12 publishes them.
- API egress is not restricted by the network policy. It needs Entra ID,
  Databricks, Redis and, when logs are forwarded, APIM and Cribl.
- Applying the module stops every `--continuous` process at its next cycle.
  Pause the schedule (`schedule_paused`) if the job must not run yet.
- The API image and the wheel are built outside Terraform and passed in by
  digest and volume path. The ingress certificate is a Kubernetes secret that
  exists before the apply.

## Notes

- **2026-11-16.** The gateway policy asked every request for a token, so the
  acceptance check's `/healthz` and `/readyz` calls got `401`. The API now has
  `GET /healthz` and `GET /readyz` operations of their own, and its catch-all
  operations cover `/api/*` only, so no request matches both. The policy tells
  a probe by its operation ID, validates the token for everything else, and
  limits the probes per client address.
