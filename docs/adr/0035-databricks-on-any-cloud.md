# 0035. Sign in to a Databricks workspace on any cloud, and read a workspace as a source

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

The platform ran against Azure Databricks only. A workspace URL was accepted
only on `*.azuredatabricks.net`, and every process signed in to the SQL
warehouse and the Jobs API with an Entra ID token for the Azure Databricks
resource, taken as its workload identity (ADR 0008, ADR 0010). A workspace on
AWS or Google Cloud takes no Entra ID token, so the sync, the canonical job,
the API and the MCP server could not use one.

Every Databricks workspace, on each of the three clouds, has a token endpoint
of its own, `/oidc/v1/token`, that answers the OAuth client credentials grant
for a service principal of the workspace with a token that lives an hour.

Separately, Ardoq did not show how a data platform is laid out. A workspace's
Unity Catalog catalogs and schemas, and the warehouses, clusters, jobs,
pipelines and serving endpoints beside them, are an estate of their own, and
their properties and tags can carry the dog-tag as a cloud's tags do
(ADR 0022).

## Decision

- A workspace URL is accepted on `*.azuredatabricks.net`,
  `*.cloud.databricks.com` and `*.gcp.databricks.com`, over `https`, without a
  path, wherever one is read.
- A process signs in to a workspace in one of two ways, chosen by one function
  for the sync, the canonical job, the API, the MCP server and the source
  below. With an OAuth client ID and secret, it asks the workspace's own
  `/oidc/v1/token` for a token, with the client credentials grant, the scope
  `all-apis` and the client as HTTP Basic credentials, following no redirect;
  an answer without a token, or with a lifetime outside one second to one day,
  is refused. Without them, a workspace on Azure takes the process's Azure
  identity as before. A workspace outside Azure without a client, and half a
  client, stop the process with a configuration error.
- The sync and the canonical job read the client from `DATABRICKS_CLIENT_ID`
  and `DATABRICKS_CLIENT_SECRET`; the API and the MCP server from
  `ARDOQ_API_DATABRICKS_CLIENT_ID` and `ARDOQ_API_DATABRICKS_CLIENT_SECRET`.
  The secret is kept out of every settings object's text.
- A `Databricks` connector, behind `connector.databricks.enabled`, reads one
  workspace at `DATABRICKS_SOURCE_HOST`, with a client of its own
  (`DATABRICKS_SOURCE_CLIENT_ID`, `DATABRICKS_SOURCE_CLIENT_SECRET`) or, on
  Azure without one, as the sync's identity. It is built only with a workspace
  of its own, `DATABRICKS_ARDOQ_WORKSPACE_ID`. The workspace it reads is apart
  from the one the sync publishes to, and may be the same one.
- It lists catalogs, each catalog's schemas and table summaries, SQL
  warehouses, clusters, jobs, pipelines and serving endpoints, following
  `next_page_token` for at most 1,000 pages a listing. A listing answered
  without its key is empty, as the service answers an empty one. A read is
  whole or the source fails for the run, as ADR 0016 requires.
- The tree is the workspace, then its catalogs and one group for each kind of
  resource present, then schemas and resources. Tables are counted on their
  catalog and schema, not listed. What Databricks provides in every workspace
  is left out: system catalogs, `information_schema`, clusters a job or a
  pipeline started, and foundation model endpoints.
- No running state is read, so two reads of an unchanged workspace give the
  same tree.
- A catalog's or a schema's properties, and a resource's tags, are kept as its
  tags and carry the dog-tag. An owner or creator that is an address is the
  owner; a group or a service principal is kept by name.
- In the canonical model the workspace is a `CLOUD_ACCOUNT`, a catalog and a
  group a `CLOUD_GROUPING`, a schema a `DATA_ASSET` and every other resource a
  `CLOUD_RESOURCE`. Unlike Jira's records (ADR 0034) they are estate: matched,
  scored and owned.
- The Terraform module and the bootstrap deploy the Azure arrangement only.
  The bootstrap's own `databricks.host` stays an Azure address; it accepts a
  source workspace on any cloud.

## Consequences

- A workspace outside Azure costs one secret for each process that signs in to
  it, where Azure needs none. The API on AKS, which held no secret of the
  warehouse, holds one in that arrangement; it remains without an Ardoq token
  or a connector's secret, and the line between it and the sync is unchanged.
- An operator who runs the platform outside Azure provisions it without this
  repository's Terraform: the workspace, the job, the secret scope and the
  API's environment are theirs to build.
- A service principal sees what it was granted. A catalog it cannot see is not
  in Ardoq, and nothing reports it as missing.
- A workspace with tens of thousands of tables costs one table-summary listing
  for each catalog, paged; tables themselves never become components.
- An account's other workspaces and its account-level settings are not read.
  One connector reads one workspace.

## Alternatives considered

- **The Databricks SDK.** Rejected: a dependency that brings its own HTTP
  client, retries and credential chain past `create_session_with_retries()`
  and `validate_url()`, for eight listings and one token request.
- **A personal access token.** Rejected: it is a person's, lives until it is
  revoked, and Databricks advises against it for unattended work.
- **Entra ID tokens everywhere.** Not possible: only Azure Databricks takes
  them.
- **Every table as a component.** Rejected: two orders of magnitude more
  components than schemas, and the data catalogue source already describes
  tables where a table matters.
- **Terraform for AWS and Google Cloud.** Left out: three arrangements to keep
  true with one tested. The code no longer prevents them.
