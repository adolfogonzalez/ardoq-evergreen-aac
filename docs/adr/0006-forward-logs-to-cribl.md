# 0006. Forward logs and audit events to Cribl Stream

- **Status:** Accepted
- **Date:** 2026-10-05

## Context

Logs and audit events only reached the local console, so security-relevant
actions such as workspace purges could not be searched, retained or alerted on
centrally. The organisation routes operational telemetry through Cribl Stream.

## Decision

- Add `CriblLogHandler`, a logging handler that sends records to a Cribl Stream
  HTTP/S (Bulk API) Source as gzipped newline-delimited JSON, authenticated with
  the source's auth token.
- Enable it by configuration, not a feature flag: it starts when
  `CRIBL_INGEST_URL` and `CRIBL_AUTH_TOKEN` are both present in APIM. Several
  commands (backup, restore, secrets verification) never contact LaunchDarkly,
  and their audit events must still be forwarded.
- Never let forwarding affect the service: enqueue only on the logging call,
  send from a background thread, drop and count when the queue is full, retry
  only when Cribl cannot have accepted a batch, and flush within a deadline at
  shutdown.
- Ship audit events as structured fields, not as a JSON string in the message.
- Send the token only over HTTPS to a validated host, with redirects refused.
- Send exceptions as type and message only; tracebacks stay in local logs.

## Consequences

- Under a long Cribl outage or sustained overload, events beyond the queue are
  dropped; the count is logged locally at shutdown.
- A Cribl source reachable only by an internal IP literal is rejected by the
  URL validator; use a DNS name.
- Local console logging is unchanged; forwarding is additive.

## Notes

- **2026-10-06.** The control-plane API (ADR 0007) runs as a separate process
  and did not forward its logs, so its security audit events, such as
  `gateway.auth.denied` and `idempotency.key.reused`, stayed local.
  `ardoq-sync-api` now loads the same `CRIBL_*` named values from APIM at
  start-up, located by the same `AZURE_SUBSCRIPTION_ID`, `RESOURCE_GROUP_NAME`
  and `APIM_SERVICE_NAME` variables as the sync. Without `APIM_SERVICE_NAME`
  it logs locally and says so.
- **2026-11-23.** Superseding the entry above: an identity that can read APIM
  named values reads every engine secret, so with forwarding on the API held
  the sync's privileges. `ardoq-sync-api` now reads `CRIBL_INGEST_URL`,
  `CRIBL_AUTH_TOKEN` and `CRIBL_LOG_LEVEL` from its own environment, as the
  canonical job does, and never reads APIM. Terraform's `forward_api_logs` sets
  the URL and level (`canonical_cribl_ingest_url`, `api_cribl_log_level`) and
  takes the token from the Kubernetes Secret `api_cribl_token_secret` names.
- **2026-11-16.** The forwarder's own records, and its HTTP stack's, are refused
  by a handler filter instead of inside `emit()`. A filter runs before the
  handler lock is taken, so the sending thread never waits on the lock that
  `logging.shutdown()` holds while it joins that thread. The session is used
  under its own lock, because `flush()` and `close()` send from their caller's
  thread.
