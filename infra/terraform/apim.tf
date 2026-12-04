# Hands the follow-the-sun schedule to the Databricks job. Every
# `ardoq-sync --continuous` process reads this value before each cycle and
# stops when it is "databricks", so no process outside the job's lock keeps
# syncing (ADR 0010).

resource "azurerm_api_management_named_value" "schedule_owner" {
  name                = "SYNC_SCHEDULE_OWNER"
  display_name        = "SYNC_SCHEDULE_OWNER"
  api_management_name = var.apim_name
  resource_group_name = var.apim_resource_group_name
  value               = "databricks"
  secret              = false
}

# With the canonical job provisioned, the sync only stages records and the job
# runs the five tasks as its own identity, on settings from its environment
# (ADR 0015). The sync refuses a pipeline ID without "job".
resource "azurerm_api_management_named_value" "canonical_execution" {
  count               = var.enable_canonical_medallion_dag ? 1 : 0
  name                = "CANONICAL_EXECUTION"
  display_name        = "CANONICAL_EXECUTION"
  api_management_name = var.apim_name
  resource_group_name = var.apim_resource_group_name
  value               = "job"
  secret              = false
}

resource "azurerm_api_management_named_value" "canonical_pipeline_id" {
  count               = var.enable_canonical_medallion_dag && var.canonical_survivorship_on_pipeline ? 1 : 0
  name                = "DATABRICKS_DLT_PIPELINE_ID"
  display_name        = "DATABRICKS_DLT_PIPELINE_ID"
  api_management_name = var.apim_name
  resource_group_name = var.apim_resource_group_name
  value               = databricks_pipeline.canonical_dlt[0].id
  secret              = false
}
