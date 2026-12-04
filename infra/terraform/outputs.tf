output "sync_job_id" {
  description = "The Databricks sync job (ARDOQ_API_SYNC_JOB_ID)."
  value       = databricks_job.sync.id
}

output "sync_job_url" {
  description = "The sync job in the Databricks workspace."
  value       = databricks_job.sync.url
}

output "api_warehouse_id" {
  description = "The API's SQL warehouse (ARDOQ_API_SQL_WAREHOUSE_ID)."
  value       = databricks_sql_endpoint.api.id
}

output "api_identity_client_id" {
  description = "Client ID of the API's managed identity, also its Databricks service principal."
  value       = azurerm_user_assigned_identity.api.client_id
}

output "redis_hostname" {
  description = "Azure Managed Redis host the API uses (port 10000, TLS, Entra ID)."
  value       = azurerm_managed_redis.api.hostname
}

output "api_service" {
  description = "In-cluster address the ingress controller routes to."
  value       = "${kubernetes_service_v1.api.metadata[0].name}.${kubernetes_namespace_v1.api.metadata[0].name}.svc.cluster.local"
}

output "api_gateway_path" {
  description = "Path of the API in API Management: the acceptance check's base URL is https://<gateway>/<path>."
  value       = azurerm_api_management_api.ardoq_sync.path
}

output "canonical_job_id" {
  description = "The canonical data model's job, when enable_canonical_medallion_dag is on."
  value       = one(databricks_job.canonical[*].id)
}

output "canonical_job_url" {
  description = "The canonical job in the Databricks workspace."
  value       = one(databricks_job.canonical[*].url)
}

output "canonical_warehouse_id" {
  description = "The canonical job's own SQL warehouse, when enable_canonical_medallion_dag is on."
  value       = one(databricks_sql_endpoint.canonical[*].id)
}

output "canonical_service_principal" {
  description = "Application ID of the canonical job's run-as identity, when enable_canonical_medallion_dag is on."
  value       = local.canonical_principal
}

output "canonical_pipeline_id" {
  description = "The survivorship pipeline (DATABRICKS_DLT_PIPELINE_ID), when it is on."
  value       = one(databricks_pipeline.canonical_dlt[*].id)
}
