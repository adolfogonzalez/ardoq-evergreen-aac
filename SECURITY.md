# Security Policy

## Reporting a vulnerability

Do not open a public issue or pull request for a security problem. Email
gonzalez.adolfo@gmail.com with:

- a description of the issue and its impact,
- the affected version or commit,
- steps to reproduce, or a proof of concept.

You will get an acknowledgement within five working days.

## Supported versions

Only the latest release on `main` receives security fixes.

## Security model in brief

- **Secrets** for the sync engine are read at runtime from Azure API Management
  named values. They are never stored in code or config files. A service
  principal's own client secret reaches a Databricks job cluster as a secret
  reference into a Databricks secret scope, never as a value. Exceptions exist
  only for processes that never hold API Management access or run before it is
  configured: the API's cursor-signing key (`ARDOQ_API_CURSOR_SECRET`), its
  Cribl token (`CRIBL_AUTH_TOKEN`) and any password-mode `ARDOQ_API_REDIS_URL`,
  injected from Kubernetes Secrets because the API is never given API
  Management; the Ardoq tokens the bootstrap's `--verify-connectivity` check
  reads from `ARDOQ_API_TOKEN_<priority>` before API Management is configured,
  sent only to the validated Ardoq host with redirects refused and never
  written or printed; and the canonical data model job's evidence signing key
  (`CANONICAL_EVIDENCE_SIGNING_KEY`) and Cribl token (`CRIBL_AUTH_TOKEN`), read
  like its client secret from a Databricks secret scope that holds nothing of
  the sync's. The sync's identity needs only the named-value read and listValue
  permissions. A credential or authorization failure stops the run and is
  audited, and so does any other lookup API Management could not answer; only a
  value it does not hold falls back to a default.
- **The MCP server reads only.** `ardoq-sync-mcp` and `POST /api/v1/mcp` serve
  read-only tools over the API's data source and the canonical model's Gold
  views (ADR 0028). The package imports no sync manager, Ardoq client, secrets
  manager or job trigger, sends no statement that writes, and binds every value
  a caller sends as a parameter. The HTTP route is not mounted unless
  `ARDOQ_API_EXPOSE_MCP=true`, needs the `sync.read` scope, bounds its body,
  charges a batch one request for each message, and refuses a browser page
  whose origin is not the API's own host on the scheme it is served on (https
  in production). Threat exposures, and an entity's `exploitation_state` and
  `inherent_risk_score`, need
  `intel.read`, or `ARDOQ_MCP_ALLOW_EXPOSURES=true` for the local process,
  which runs as the person who starts it and holds no credential of its own.
- **The Lakebase copy adds no stored credential.** With
  `ARDOQ_API_SERVING_STORE=lakebase` the API and the MCP server read a copy of
  their views in Lakebase Postgres (ADR 0057). The API mints a one-hour
  database credential as the Databricks identity it already has, keeps it in
  memory only and out of every log line, error and `repr`, and refuses to start
  with a stored Postgres password. It verifies the server's certificate and
  name against a named file of certificate authorities, reads in a read-only
  session, binds every value as a parameter and names only tables on an
  allow-list. Before it serves the copy it checks that neither its role nor a
  role that one is a member of could change a served table, create in the
  schema or the database, or is a superuser; the check reads Postgres's
  catalogue at each reading of the copy's state, at most once a minute, and
  does not cover other schemas. The credential is asked for only by that
  reading, never under a request. The API's identity
  is granted each copied table by name, and the views only the MCP tools read
  are copied only while the MCP endpoint is on.
- **Outbound URLs** must be `https` and are validated against SSRF: private,
  loopback, link-local and reserved addresses are rejected in any IPv4 or
  IPv4-embedded IPv6 notation, as are single-label hosts, names under
  `.localhost`, `.local`, `.internal`, `.svc` and `.cluster`, embedded
  credentials and percent-encoded path traversal. A link a server supplies (a
  next page, a contributors URL) is followed only on the configured host, over
  `https`, with no user in it, no path that climbs and at most 2,048
  characters; the Lucidchart search follows a next link only to the search
  path. Redirects are refused before a redirect's body is read.
- **Responses** are read under a byte bound by every session the platform
  builds (512 MiB; 64 MiB for Lucidchart): a body past it is refused while it is
  read, counted after decompression, so an oversized or endless response is
  never held in memory.
- **Credential-named values** (`password`, `secret`, `token`, `api key`,
  `authorization`, `ssh_key`, `signing_key` and their spellings with spaces,
  dots, hyphens or underscores) are redacted from the sync state, catalogues,
  Bronze, staged batches, a drawing's custom data and any value mapped to an
  Ardoq field, and from backups and archives as they are taken. A restore gives
  a redacted field the value the live record holds now, or leaves it out of a
  record that no longer exists; the redaction marker is never written to Ardoq.
  Backups and archives are written owner-only inside the storage base path, and
  the records a run keeps for the canonical model are held, redacted, in a
  temporary file only the process's user can read, removed when the run ends.
- **Architecture repositories** refuse symlinks, bound file sizes, counts and
  depth, and resolve interface specifications inside the repository only.
  Policy files configure rules with plain values; they cannot make the engine
  evaluate expressions or patterns, and the pattern library a policy names must
  lie inside its own repository, reached through no symlink. The pull-request
  gate compares changed paths in one normal form, reads a path git prints
  quoted as the path it names, and fails on a path or a repository root outside
  the working tree.
- **CI** holds no secrets and uses no `pull_request_target` trigger, so
  pull-request code never runs with Ardoq or provider credentials; a test
  enforces this. Pull requests run only on ephemeral GitHub-hosted runners,
  never on the persistent self-hosted one, and every action is pinned to a
  commit SHA (ADR 0025). Text written into pull-request annotations is escaped.
- **Storage paths** are resolved and confined to the configured storage base path.
  A workspace's backups and archives are filed under a key no other workspace ID
  can produce, so one workspace is never restored from another's backups.
- **Environment bootstrap** (`scripts/bootstrap_platform.py`) accepts secrets
  only as Key Vault references and never asks for or writes a secret value. It
  confines every output path to the target directory and validates every
  identifier and URL. Its connectivity check refuses redirects, so the Ardoq
  token never reaches another host.
- **Catalog content fingerprints** are unkeyed SHA-256 digests cut to 64 bits,
  which detect change but prove nothing; the state file is not signed.
  `HMAC_SALT_KEY` signs evidence only.
- **Logged strings**, including exception text from remote APIs, are stripped of
  control characters and length-capped. A test checks every log call for an
  exception passed or interpolated without `sanitize_for_log`; other values from
  outside the process are sanitised by convention and in review.
- **HTTP sessions** speak only verified HTTPS, follow no redirect (an API key
  sent as a custom header would follow one) and bound their retries. A POST is
  retried only where that is safe: one that only reads or carries an
  idempotency key, or a SQL statement the warehouse refused with 429 or 503
  before running it. An Ardoq batch is never retried.
- **Inventory reads** are whole or not at all: a failed, malformed or truncated
  page, or a pagination link to another host, fails that source for the run, so
  an attacker who can cut a response short cannot make the sync delete what it
  did not read. A vCenter session the VMware connector opens is ended after the
  run.
- **Threat-intel queries** embed only validated technology names, CVE IDs and
  STIX IDs, so provider content cannot alter a GTI filter or a Sentinel KQL query.
- **TLP:RED** threat intelligence from Sentinel is never published to Ardoq,
  whether marked by `TLPLevel` or by a STIX TLP 1.0 or 2.0 marking reference.
- **Evidence** is signed with HMAC-SHA256 and written once; pull-request jobs
  verify its digest without ever receiving the key. The digest and signature of
  an `ardoq-sync.evidence/v2` envelope cover its category, source and creation
  time as well as its content, so one envelope cannot pass for another category
  or a newer run, and every reader checks the digest before it uses an envelope.
  A signing key shorter than 32 characters is refused.
- **Unity Catalog publishing** binds every value as a SQL parameter and every
  object name through `IDENTIFIER`, authenticates with Entra ID, and exposes
  only views that omit raw payloads; consumers never receive table grants.
- **The control-plane API** verifies Entra ID tokens (RS256 only; issuer,
  audience, expiry and subject required) behind Azure API Management,
  authorises by scope, requires a typed confirmation plus `workspaces.admin`
  for destructive operations, rate-limits per caller, caps request bodies,
  signs pagination cursors and binds them to their collection, requires
  `Idempotency-Key` on every unsafe method, and never returns exception text.
  Signing keys are fetched with a timeout and at most once per cooldown for an
  unknown key ID. Scopes come only from the claim shapes Entra ID issues:
  `scp` as a space-separated string and `roles` as a list of strings. A claim
  in any other shape, or a non-string role, grants nothing, so a mapping's keys
  or a string's characters can never become scopes. Only one engine operation
  runs at a time, and a worker that
  lost its lease cannot change the job another replica resumed. At the gateway
  only `/healthz` and `/readyz` are served without a token.
- **Audit events** record every destructive or security-relevant action and can
  be forwarded to Cribl Stream over HTTPS; forwarded logs never include
  tracebacks.

[docs/ardoq_sync_architecture.md](docs/ardoq_sync_architecture.md) covers each
control in detail. Static security checks run in CI through ruff's
flake8-bandit (`S`) rules.
