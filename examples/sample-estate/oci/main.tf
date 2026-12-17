# A small, typical application for checking the OCI source against: a container
# instance behind a load balancer, with a table, a queue, a bucket and an image
# repository. Lowest shapes; destroy it when the check is done.

terraform {
  required_version = ">= 1.6"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0"
    }
  }
}

variable "compartment_id" {
  type        = string
  description = "The compartment the estate is created in."
}

variable "region" {
  type        = string
  description = "The region the estate is created in."
}

variable "estate" {
  type        = string
  default     = "sample-estate"
  description = "The prefix of every resource's name."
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

variable "container_shape" {
  type        = string
  default     = "CI.Standard.A1.Flex"
  description = "The container instance's shape; the Arm shape counts against the Always Free allowance."
}

variable "tag_namespace" {
  type        = string
  default     = ""
  description = "A tag namespace that defines dog-tag and Owner. Empty: both are free-form tags."
}

provider "oci" {
  region = var.region
}

locals {
  defined  = var.tag_namespace != ""
  freeform = local.defined ? {} : { "dog-tag" = var.dog_tag, "Owner" = var.owner }
  defined_tags = local.defined ? {
    "${var.tag_namespace}.dog-tag" = var.dog_tag
    "${var.tag_namespace}.Owner"   = var.owner
  } : {}
  # A table's name allows no hyphen.
  table = "${replace(var.estate, "-", "_")}_orders"
}

data "oci_identity_availability_domains" "all" {
  compartment_id = var.compartment_id
}

data "oci_objectstorage_namespace" "this" {
  compartment_id = var.compartment_id
}

resource "oci_core_vcn" "network" {
  compartment_id = var.compartment_id
  display_name   = "${var.estate}-network"
  cidr_blocks    = ["10.30.0.0/16"]
  freeform_tags  = local.freeform
  defined_tags   = local.defined_tags
}

resource "oci_core_internet_gateway" "gateway" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.network.id
  display_name   = "${var.estate}-gateway"
  freeform_tags  = local.freeform
  defined_tags   = local.defined_tags
}

resource "oci_core_route_table" "routes" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.network.id
  display_name   = "${var.estate}-routes"
  freeform_tags  = local.freeform
  defined_tags   = local.defined_tags

  route_rules {
    destination       = "0.0.0.0/0"
    network_entity_id = oci_core_internet_gateway.gateway.id
  }
}

resource "oci_core_security_list" "web" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.network.id
  display_name   = "${var.estate}-web"
  freeform_tags  = local.freeform
  defined_tags   = local.defined_tags

  egress_security_rules {
    destination = "0.0.0.0/0"
    protocol    = "all"
  }

  ingress_security_rules {
    source   = "0.0.0.0/0"
    protocol = "6"
    tcp_options {
      min = 80
      max = 80
    }
  }
}

resource "oci_core_subnet" "web" {
  compartment_id    = var.compartment_id
  vcn_id            = oci_core_vcn.network.id
  display_name      = "${var.estate}-web"
  cidr_block        = "10.30.1.0/24"
  route_table_id    = oci_core_route_table.routes.id
  security_list_ids = [oci_core_security_list.web.id]
  freeform_tags     = local.freeform
  defined_tags      = local.defined_tags
}

resource "oci_container_instances_container_instance" "web" {
  compartment_id      = var.compartment_id
  availability_domain = data.oci_identity_availability_domains.all.availability_domains[0].name
  display_name        = "${var.estate}-web"
  shape               = var.container_shape
  freeform_tags       = local.freeform
  defined_tags        = local.defined_tags

  shape_config {
    ocpus         = 1
    memory_in_gbs = 1
  }

  containers {
    display_name = "web"
    image_url    = "docker.io/library/nginx:stable"
  }

  vnics {
    subnet_id             = oci_core_subnet.web.id
    is_public_ip_assigned = true
  }
}

resource "oci_load_balancer_load_balancer" "web" {
  compartment_id = var.compartment_id
  display_name   = "${var.estate}-web"
  shape          = "flexible"
  subnet_ids     = [oci_core_subnet.web.id]
  freeform_tags  = local.freeform
  defined_tags   = local.defined_tags

  shape_details {
    minimum_bandwidth_in_mbps = 10
    maximum_bandwidth_in_mbps = 10
  }
}

resource "oci_load_balancer_backend_set" "web" {
  load_balancer_id = oci_load_balancer_load_balancer.web.id
  name             = "web"
  policy           = "ROUND_ROBIN"

  health_checker {
    protocol = "HTTP"
    port     = 80
    url_path = "/"
  }
}

resource "oci_load_balancer_backend" "web" {
  load_balancer_id = oci_load_balancer_load_balancer.web.id
  backendset_name  = oci_load_balancer_backend_set.web.name
  ip_address       = oci_container_instances_container_instance.web.vnics[0].private_ip
  port             = 80
}

resource "oci_load_balancer_listener" "web" {
  load_balancer_id         = oci_load_balancer_load_balancer.web.id
  default_backend_set_name = oci_load_balancer_backend_set.web.name
  name                     = "web"
  port                     = 80
  protocol                 = "HTTP"
}

resource "oci_nosql_table" "orders" {
  compartment_id = var.compartment_id
  name           = local.table
  ddl_statement  = "CREATE TABLE IF NOT EXISTS ${local.table} (id STRING, PRIMARY KEY (id))"
  freeform_tags  = local.freeform
  defined_tags   = local.defined_tags

  table_limits {
    max_read_units     = 1
    max_write_units    = 1
    max_storage_in_gbs = 1
  }
}

resource "oci_queue_queue" "events" {
  compartment_id = var.compartment_id
  display_name   = "${var.estate}-events"
  freeform_tags  = local.freeform
  defined_tags   = local.defined_tags
}

resource "oci_objectstorage_bucket" "assets" {
  compartment_id = var.compartment_id
  namespace      = data.oci_objectstorage_namespace.this.namespace
  name           = "${var.estate}-assets"
  freeform_tags  = local.freeform
  defined_tags   = local.defined_tags
}

resource "oci_artifacts_container_repository" "web" {
  compartment_id = var.compartment_id
  display_name   = "${var.estate}-web"
  freeform_tags  = local.freeform
  defined_tags   = local.defined_tags
}

output "address" {
  value = oci_load_balancer_load_balancer.web.ip_address_details[0].ip_address
}
