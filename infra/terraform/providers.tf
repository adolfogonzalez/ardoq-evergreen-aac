provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

# Authenticates as the caller (Azure CLI or a pipeline's workload identity).
provider "databricks" {
  host = var.databricks_host
}

provider "kubernetes" {
  config_path    = var.kubeconfig_path
  config_context = var.kube_context
}
