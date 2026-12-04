# Azure Managed Redis for the API's jobs and idempotency records. Access keys
# are off: the API authenticates with its Entra ID identity. The cache is
# reachable only through its private endpoint.

resource "azurerm_managed_redis" "api" {
  name                      = "${local.name}-api"
  location                  = var.location
  resource_group_name       = var.resource_group_name
  sku_name                  = var.redis_sku_name
  high_availability_enabled = var.redis_high_availability
  public_network_access     = "Disabled"
  tags                      = local.tags

  default_database {
    access_keys_authentication_enabled = false
    client_protocol                    = "Encrypted"
    clustering_policy                  = "NoCluster"
    eviction_policy                    = "NoEviction"
  }
}

resource "azurerm_managed_redis_access_policy_assignment" "api" {
  managed_redis_id = azurerm_managed_redis.api.id
  object_id        = azurerm_user_assigned_identity.api.principal_id
}

resource "azurerm_private_endpoint" "redis" {
  name                = "${local.name}-redis-pe"
  location            = var.location
  resource_group_name = var.resource_group_name
  subnet_id           = var.private_endpoint_subnet_id
  tags                = local.tags

  private_service_connection {
    name                           = "${local.name}-redis"
    private_connection_resource_id = azurerm_managed_redis.api.id
    subresource_names              = ["redisEnterprise"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "redis"
    private_dns_zone_ids = [var.redis_private_dns_zone_id]
  }
}
