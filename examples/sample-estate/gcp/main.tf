# A small, typical application for checking the GCP source against: a container
# service behind a load balancer, with a document database, a bucket, a topic and
# an image repository. Lowest tiers; destroy it when the check is done.

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

variable "project" {
  type        = string
  description = "The project the estate is created in."
}

variable "region" {
  type        = string
  default     = "us-central1"
  description = "The region of the regional resources."
}

variable "estate" {
  type        = string
  default     = "sample-estate"
  description = "The prefix of every resource's name."
}

variable "dog_tag" {
  type        = string
  default     = "apm10001"
  description = "The application's key, lower-cased as a label value must be."
}

variable "owner" {
  type        = string
  description = "The owner, as a label value: lower-case letters, digits, hyphens and underscores."
}

provider "google" {
  project = var.project
  region  = var.region
}

locals {
  labels = {
    "dog-tag" = var.dog_tag
    "owner"   = var.owner
  }
  services = [
    "artifactregistry.googleapis.com",
    "firestore.googleapis.com",
    "run.googleapis.com",
  ]
}

resource "google_project_service" "needed" {
  for_each           = toset(local.services)
  service            = each.value
  disable_on_destroy = false
}

resource "google_cloud_run_v2_service" "web" {
  name                = "${var.estate}-web"
  location            = var.region
  deletion_protection = false
  # Reached only through the load balancer, and by no one without a grant.
  ingress = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  labels  = local.labels

  template {
    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }
    containers {
      image = "us-docker.pkg.dev/cloudrun/container/hello"
    }
  }

  depends_on = [google_project_service.needed]
}

resource "google_compute_region_network_endpoint_group" "web" {
  name                  = "${var.estate}-web"
  region                = var.region
  network_endpoint_type = "SERVERLESS"

  cloud_run {
    service = google_cloud_run_v2_service.web.name
  }
}

resource "google_compute_backend_service" "web" {
  name                  = "${var.estate}-web"
  protocol              = "HTTP"
  load_balancing_scheme = "EXTERNAL_MANAGED"

  backend {
    group = google_compute_region_network_endpoint_group.web.id
  }
}

resource "google_compute_url_map" "web" {
  name            = "${var.estate}-web"
  default_service = google_compute_backend_service.web.id
}

resource "google_compute_target_http_proxy" "web" {
  name    = "${var.estate}-web"
  url_map = google_compute_url_map.web.id
}

resource "google_compute_global_forwarding_rule" "web" {
  name                  = "${var.estate}-web"
  target                = google_compute_target_http_proxy.web.id
  port_range            = "80"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  labels                = local.labels
}

# A Firestore database takes no labels, so it carries no dog-tag.
resource "google_firestore_database" "orders" {
  name                    = "${var.estate}-orders"
  location_id             = var.region
  type                    = "FIRESTORE_NATIVE"
  delete_protection_state = "DELETE_PROTECTION_DISABLED"
  deletion_policy         = "DELETE"

  depends_on = [google_project_service.needed]
}

resource "google_storage_bucket" "assets" {
  name                        = "${var.estate}-assets-${var.project}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true
  labels                      = local.labels
}

resource "google_pubsub_topic" "events" {
  name   = "${var.estate}-events"
  labels = local.labels
}

resource "google_artifact_registry_repository" "web" {
  repository_id = "${var.estate}-web"
  location      = var.region
  format        = "DOCKER"
  labels        = local.labels

  depends_on = [google_project_service.needed]
}

output "address" {
  value = google_compute_global_forwarding_rule.web.ip_address
}
