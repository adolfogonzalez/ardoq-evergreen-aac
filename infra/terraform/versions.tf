terraform {
  required_version = ">= 1.9.0, < 2.0.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.40"
    }
    databricks = {
      source = "databricks/databricks"
      # 1.113 is the first release with the Lakebase synced table resource
      # (lakebase.tf).
      version = "~> 1.113"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.38"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
  }

  # Remote state in an Azure Storage container. Supply the account, container
  # and key with -backend-config at init.
  backend "azurerm" {}
}
