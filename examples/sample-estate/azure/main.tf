# A small, typical application for checking the Azure source against: a container
# group behind a load balancer, with a document database, a queue, a storage
# account and an image registry. Lowest tiers; destroy it when the check is done.

terraform {
  required_version = ">= 1.6"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.40"
    }
  }
}

variable "subscription_id" {
  type        = string
  description = "The subscription the estate is created in."
}

variable "location" {
  type        = string
  default     = "eastus2"
  description = "The region of every resource."
}

variable "estate" {
  type        = string
  default     = "sample-estate"
  description = "The prefix of every resource's name."
}

variable "suffix" {
  type        = string
  description = "Lower-case letters and digits that make the globally unique names unique."
}

variable "dog_tag" {
  type        = string
  default     = "APM10001"
  description = "The application's key, written to the dog-tag of every resource."
}

variable "owner" {
  type        = string
  description = "The owner's address, written to the Owner tag of every resource."
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

locals {
  tags = {
    "dog-tag" = var.dog_tag
    "Owner"   = var.owner
  }
  # Storage and registry names allow no hyphen.
  compact = "${replace(var.estate, "-", "")}${var.suffix}"
}

resource "azurerm_resource_group" "estate" {
  name     = "rg-${var.estate}"
  location = var.location
  tags     = local.tags
}

resource "azurerm_virtual_network" "network" {
  name                = "${var.estate}-network"
  resource_group_name = azurerm_resource_group.estate.name
  location            = azurerm_resource_group.estate.location
  address_space       = ["10.40.0.0/16"]
  tags                = local.tags
}

resource "azurerm_subnet" "web" {
  name                 = "web"
  resource_group_name  = azurerm_resource_group.estate.name
  virtual_network_name = azurerm_virtual_network.network.name
  address_prefixes     = ["10.40.1.0/24"]

  delegation {
    name = "containers"
    service_delegation {
      name    = "Microsoft.ContainerInstance/containerGroups"
      actions = ["Microsoft.Network/virtualNetworks/subnets/action"]
    }
  }
}

resource "azurerm_container_group" "web" {
  name                = "${var.estate}-web"
  resource_group_name = azurerm_resource_group.estate.name
  location            = azurerm_resource_group.estate.location
  os_type             = "Linux"
  ip_address_type     = "Private"
  subnet_ids          = [azurerm_subnet.web.id]
  tags                = local.tags

  container {
    name   = "web"
    image  = "mcr.microsoft.com/azuredocs/aci-helloworld:latest"
    cpu    = "0.5"
    memory = "0.5"

    ports {
      port     = 80
      protocol = "TCP"
    }
  }
}

resource "azurerm_public_ip" "web" {
  name                = "${var.estate}-web"
  resource_group_name = azurerm_resource_group.estate.name
  location            = azurerm_resource_group.estate.location
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = local.tags
}

resource "azurerm_lb" "web" {
  name                = "${var.estate}-web"
  resource_group_name = azurerm_resource_group.estate.name
  location            = azurerm_resource_group.estate.location
  sku                 = "Standard"
  tags                = local.tags

  frontend_ip_configuration {
    name                 = "web"
    public_ip_address_id = azurerm_public_ip.web.id
  }
}

resource "azurerm_lb_backend_address_pool" "web" {
  name            = "web"
  loadbalancer_id = azurerm_lb.web.id
}

resource "azurerm_lb_backend_address_pool_address" "web" {
  name                    = "web"
  backend_address_pool_id = azurerm_lb_backend_address_pool.web.id
  virtual_network_id      = azurerm_virtual_network.network.id
  ip_address              = azurerm_container_group.web.ip_address
}

resource "azurerm_lb_probe" "web" {
  name            = "web"
  loadbalancer_id = azurerm_lb.web.id
  protocol        = "Tcp"
  port            = 80
}

resource "azurerm_lb_rule" "web" {
  name                           = "web"
  loadbalancer_id                = azurerm_lb.web.id
  protocol                       = "Tcp"
  frontend_port                  = 80
  backend_port                   = 80
  frontend_ip_configuration_name = "web"
  backend_address_pool_ids       = [azurerm_lb_backend_address_pool.web.id]
  probe_id                       = azurerm_lb_probe.web.id
  disable_outbound_snat          = true
}

resource "azurerm_cosmosdb_account" "orders" {
  name                = "${var.estate}-orders-${var.suffix}"
  resource_group_name = azurerm_resource_group.estate.name
  location            = azurerm_resource_group.estate.location
  offer_type          = "Standard"
  tags                = local.tags

  capabilities {
    name = "EnableServerless"
  }

  consistency_policy {
    consistency_level = "Session"
  }

  geo_location {
    location          = azurerm_resource_group.estate.location
    failover_priority = 0
  }
}

resource "azurerm_servicebus_namespace" "events" {
  name                = "${var.estate}-events-${var.suffix}"
  resource_group_name = azurerm_resource_group.estate.name
  location            = azurerm_resource_group.estate.location
  sku                 = "Basic"
  tags                = local.tags
}

resource "azurerm_servicebus_queue" "events" {
  name         = "events"
  namespace_id = azurerm_servicebus_namespace.events.id
}

resource "azurerm_storage_account" "assets" {
  name                            = substr(local.compact, 0, 24)
  resource_group_name             = azurerm_resource_group.estate.name
  location                        = azurerm_resource_group.estate.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = false
  min_tls_version                 = "TLS1_2"
  tags                            = local.tags
}

resource "azurerm_container_registry" "web" {
  name                = substr("${local.compact}web", 0, 50)
  resource_group_name = azurerm_resource_group.estate.name
  location            = azurerm_resource_group.estate.location
  sku                 = "Basic"
  admin_enabled       = false
  tags                = local.tags
}

output "address" {
  value = azurerm_public_ip.web.ip_address
}
