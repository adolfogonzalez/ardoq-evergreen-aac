# The API's identity: AKS workload identity federated to this managed identity.
# It holds no engine credential (ADR 0009): it runs the sync job, reads the
# consumer views and uses Redis.

resource "azurerm_user_assigned_identity" "api" {
  name                = "${local.name}-api"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = local.tags
}

resource "azurerm_federated_identity_credential" "api" {
  name                      = "${local.name}-api-aks"
  user_assigned_identity_id = azurerm_user_assigned_identity.api.id
  issuer                    = data.azurerm_kubernetes_cluster.aks.oidc_issuer_url
  subject                   = "system:serviceaccount:${var.namespace}:${local.service_account_name}"
  audience                  = ["api://AzureADTokenExchange"]
}
