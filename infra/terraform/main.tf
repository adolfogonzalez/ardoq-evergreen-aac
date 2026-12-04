locals {
  name                 = "ardoq-sync-${var.environment}"
  service_account_name = "ardoq-sync-api"
  api_labels = {
    "app.kubernetes.io/name"       = "ardoq-sync-api"
    "app.kubernetes.io/part-of"    = "ardoq-sync"
    "app.kubernetes.io/managed-by" = "terraform"
  }
  tags = merge(var.tags, {
    application = "ardoq-sync"
    environment = var.environment
  })

  # ADR 0009 and 0011: the API passes every parameter on every run; the schedule
  # uses the defaults. Each becomes the ardoq-sync option of the same name.
  job_parameters = {
    operation    = "scheduled"
    sources      = ""
    workspace_id = ""
    confirm      = ""
    backup_kind  = ""
    target       = ""
    providers    = ""
    environment  = ""
    request_id   = ""
  }
  # The catalog views (ADR 0008), the API's read model (ADR 0011) and the typed
  # readiness view the API and MCP read checks from (ADR 0031).
  consumer_views = [
    "v_sources", "v_catalog_items", "v_sync_runs",
    "v_backups", "v_evidence", "v_sync_run_results", "v_environments", "v_enabled_sources",
    "v_evidence_ardoq_readiness",
  ]
}

data "azurerm_kubernetes_cluster" "aks" {
  name                = var.aks_cluster_name
  resource_group_name = var.aks_resource_group_name
}
