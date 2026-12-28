# The copy of the API's views in Lakebase Postgres (ADR 0057), off unless
# lakebase_serving_enabled is set: a Lakebase project whose endpoint scales to
# zero, one synced table for each view the API and its MCP tools read, the job
# that refreshes them after each sync and canonical run, and the API identity's
# Postgres role. The SQL warehouse stays the API's default store and its
# fallback, and this file adds no credential: the API reads the copy as the
# Databricks identity it already has.
#
# What stays outside Terraform is in Runbook 32. The views must exist before
# their copies can be made, so on a first apply this fails until the sync (and,
# with the canonical model, the canonical job) has run once; apply again. An
# apply that adds tables takes -parallelism=1, since the workspace refuses two
# tables that join the pipeline at once, and Terraform cannot order the
# instances of one resource. The tables it added are offline until the refresh
# job has run. And the API role's right to read the copy is a Postgres GRANT,
# which the owner of the synced tables runs once.

locals {
  lakebase_enabled = var.lakebase_serving_enabled

  # One declaration for the API's allow-list and for what is copied: a view that
  # is not in this file is neither copied nor readable.
  lakebase_served = jsondecode(file("${path.module}/../../src/ardoq_sync/api/serving_tables.json")).tables
  lakebase_layer_schema = {
    read_model = var.unity_catalog_schema
    gold       = local.canonical_schemas.gold
  }
  # The Gold views exist only with the canonical model, and the ones only the
  # MCP tools read are copied only while the endpoint is on: the API's identity
  # is granted those views on the same condition (api_mcp_gold_views), the view
  # of exposures among them.
  #
  # A copy carries no mask and holds what the identity of its pipeline reads. A
  # masked view (ADR 0061) answers by who asks, and that identity may read it
  # unmasked, so in a masked deployment each copy is made from the table of the
  # view's masked rows, which the publisher writes for every view and which
  # reads the same to everyone. The copy keeps the view's name either way.
  lakebase_source_suffix = var.read_model_masking_secret_scope == "" ? "" : "__masked"
  lakebase_tables = {
    for table in local.lakebase_served : table.view => {
      source      = "${var.unity_catalog_catalog}.${local.lakebase_layer_schema[table.layer]}.${table.view}${local.lakebase_source_suffix}"
      primary_key = table.primary_key
    }
    if local.lakebase_enabled && (
      table.layer == "read_model" ||
      (local.canonical_enabled && (var.api_expose_mcp || !try(table.mcp, false)))
    )
  }
  # The pipeline of the first table carries every other one, so one refresh
  # copies them all and they cost one pipeline.
  lakebase_first_table = one(slice(sort(keys(local.lakebase_tables)), 0, min(1, length(local.lakebase_tables))))
  lakebase_other_tables = {
    for view, table in local.lakebase_tables : view => table if view != local.lakebase_first_table
  }
  lakebase_synced_schema = "${var.unity_catalog_catalog}.${var.lakebase_synced_schema}"
  lakebase_branch        = one(databricks_postgres_project.serving[*].status.default_branch)
  lakebase_pipeline_id   = one(databricks_postgres_synced_table.first[*].status.pipeline_id)
}

resource "databricks_postgres_project" "serving" {
  count      = local.lakebase_enabled ? 1 : 0
  project_id = local.name

  spec = {
    pg_version   = 17
    display_name = "${local.name} serving copy"
    # No password signs in to this project: every role presents a credential
    # Databricks mints for an hour.
    enable_pg_native_login = false
    custom_tags = [
      { key = "application", value = "ardoq-sync" },
      { key = "environment", value = var.environment },
    ]
  }

  initial_endpoint_spec = {
    autoscaling_limit_min_cu = var.lakebase_min_compute_units
    autoscaling_limit_max_cu = var.lakebase_max_compute_units
    suspend_timeout_duration = "${var.lakebase_suspend_after_seconds}s"
  }

  lifecycle {
    precondition {
      condition     = var.lakebase_min_compute_units <= var.lakebase_max_compute_units
      error_message = "lakebase_min_compute_units must not exceed lakebase_max_compute_units."
    }
  }
}

# The read-write endpoint every branch is created with, adopted so that its size
# and its scale to zero are held here and its host can be read.
resource "databricks_postgres_endpoint" "serving" {
  count            = local.lakebase_enabled ? 1 : 0
  endpoint_id      = "primary"
  parent           = local.lakebase_branch
  replace_existing = true

  spec = {
    endpoint_type            = "ENDPOINT_TYPE_READ_WRITE"
    autoscaling_limit_min_cu = var.lakebase_min_compute_units
    autoscaling_limit_max_cu = var.lakebase_max_compute_units
    suspend_timeout_duration = "${var.lakebase_suspend_after_seconds}s"
  }
}

# The schema the synced tables are registered in; its name is also the Postgres
# schema that holds them.
resource "databricks_schema" "lakebase_serving" {
  count        = local.lakebase_enabled ? 1 : 0
  catalog_name = var.unity_catalog_catalog
  name         = var.lakebase_synced_schema
  comment      = "Synced tables: the copy of the ardoq-sync API's views in Lakebase Postgres. Managed by Terraform."
}

# Every view is copied as a snapshot: a view has no change data feed, which the
# incremental modes need. A snapshot reads the whole view at each refresh.
resource "databricks_postgres_synced_table" "first" {
  count           = local.lakebase_enabled ? 1 : 0
  synced_table_id = "${local.lakebase_synced_schema}.${local.lakebase_first_table}"

  spec = {
    source_table_full_name             = local.lakebase_tables[local.lakebase_first_table].source
    primary_key_columns                = local.lakebase_tables[local.lakebase_first_table].primary_key
    scheduling_policy                  = "SNAPSHOT"
    branch                             = local.lakebase_branch
    postgres_database                  = var.lakebase_database
    create_database_objects_if_missing = true
    new_pipeline_spec = {
      storage_catalog = var.unity_catalog_catalog
      storage_schema  = var.lakebase_synced_schema
    }
  }

  depends_on = [databricks_schema.lakebase_serving, databricks_postgres_endpoint.serving]
}

resource "databricks_postgres_synced_table" "others" {
  for_each        = local.lakebase_other_tables
  synced_table_id = "${local.lakebase_synced_schema}.${each.key}"

  spec = {
    source_table_full_name             = each.value.source
    primary_key_columns                = each.value.primary_key
    scheduling_policy                  = "SNAPSHOT"
    branch                             = local.lakebase_branch
    postgres_database                  = var.lakebase_database
    create_database_objects_if_missing = true
    existing_pipeline_id               = local.lakebase_pipeline_id
  }
}

# The state of a synced table names its pipeline, and the workspace answers it
# with 403 to an identity that may not see that pipeline: the API then knows
# nothing of its copy and reads the warehouse for good. The identity that applies
# this stays the owner.
resource "databricks_permissions" "lakebase_pipeline" {
  count       = local.lakebase_enabled ? 1 : 0
  pipeline_id = local.lakebase_pipeline_id

  access_control {
    group_name       = var.job_admin_group
    permission_level = "CAN_MANAGE"
  }

  access_control {
    service_principal_name = databricks_service_principal.api.application_id
    permission_level       = "CAN_VIEW"
  }
}

# One refresh at a time, and one asked for during another waits for it: the sync
# job and the canonical job both end by running this one.
resource "databricks_job" "lakebase_refresh" {
  count       = local.lakebase_enabled ? 1 : 0
  name        = "${local.name}-lakebase-refresh"
  description = "Refreshes the copy of the ardoq-sync API's views in Lakebase Postgres (ADR 0057). Run by the sync job and the canonical job as their last task. Managed by Terraform."

  max_concurrent_runs = 1
  timeout_seconds     = 3600

  queue {
    enabled = true
  }

  task {
    task_key        = "refresh_synced_tables"
    timeout_seconds = 3000
    # A snapshot is safe to take again.
    max_retries = 1

    pipeline_task {
      pipeline_id  = local.lakebase_pipeline_id
      full_refresh = false
    }
  }

  email_notifications {
    on_failure = var.failure_notification_emails
  }

  tags = {
    application = "ardoq-sync"
    environment = var.environment
  }

  # Every table is in the pipeline before the first refresh is asked for.
  depends_on = [databricks_postgres_synced_table.others]
}

resource "databricks_permissions" "lakebase_refresh_job" {
  count  = local.lakebase_enabled ? 1 : 0
  job_id = databricks_job.lakebase_refresh[0].id

  access_control {
    group_name       = var.job_admin_group
    permission_level = "CAN_MANAGE"
  }

  # The identities whose jobs end by running the refresh.
  dynamic "access_control" {
    for_each = toset(compact([
      data.databricks_service_principal.sync.application_id,
      local.canonical_enabled ? local.canonical_principal : "",
    ]))
    content {
      service_principal_name = access_control.value
      permission_level       = "CAN_MANAGE_RUN"
    }
  }
}

# The Postgres role of the API's Databricks identity. It signs in with a
# credential Databricks mints for an hour and belongs to no other role; what it
# may read is granted in Postgres (Runbook 32), and the API refuses
# the copy if the role could change a table.
resource "databricks_postgres_role" "api" {
  count   = local.lakebase_enabled ? 1 : 0
  role_id = "ardoq-sync-api"
  parent  = local.lakebase_branch

  spec = {
    identity_type    = "SERVICE_PRINCIPAL"
    postgres_role    = databricks_service_principal.api.application_id
    auth_method      = "LAKEBASE_OAUTH_V1"
    membership_roles = []
  }
}

# The API asks the workspace for the state of each synced table, which needs the
# schema, the table and the pipeline (databricks_permissions.lakebase_pipeline)
# to be visible to it. Which privilege that takes on the first two is not
# documented, so it is given what it holds on the views themselves and no more:
# USE_SCHEMA, and SELECT on each table that is copied, never on the schema. Its
# rows are read in Postgres, by the grants of the output lakebase_role_grants.
resource "databricks_grant" "api_lakebase_schema" {
  count      = local.lakebase_enabled ? 1 : 0
  schema     = local.lakebase_synced_schema
  principal  = databricks_service_principal.api.application_id
  privileges = ["USE_SCHEMA"]
  depends_on = [databricks_schema.lakebase_serving]
}

resource "databricks_grant" "api_lakebase_tables" {
  for_each   = local.lakebase_tables
  table      = "${local.lakebase_synced_schema}.${each.key}"
  principal  = databricks_service_principal.api.application_id
  privileges = ["SELECT"]
  depends_on = [
    databricks_grant.api_lakebase_schema,
    databricks_postgres_synced_table.first,
    databricks_postgres_synced_table.others,
  ]

  # A table that is replaced, as each is when its deployment is masked, takes its
  # grant with it, and the state would still hold it: the API would read the
  # warehouse until a second apply.
  lifecycle {
    replace_triggered_by = [
      databricks_postgres_synced_table.first,
      databricks_postgres_synced_table.others,
    ]
  }
}
