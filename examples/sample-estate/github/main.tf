# A small, typical repository for checking the GitHub source against: a service's
# code with a package manifest, named for its application by a topic. Destroy it
# when the check is done.

terraform {
  required_version = ">= 1.6"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.0"
    }
  }
}

variable "organisation" {
  type        = string
  description = "The organisation the repository is created in."
}

variable "estate" {
  type        = string
  default     = "sample-estate"
  description = "The prefix of the repository's name."
}

variable "dog_tag" {
  type        = string
  default     = "apm10001"
  description = "The application's key, lower-cased as a topic must be."
}

# The token is read from GITHUB_TOKEN.
provider "github" {
  owner = var.organisation
}

resource "github_repository" "web" {
  name        = "${var.estate}-web"
  description = "Sample service for checking the inventory."
  visibility  = "private"
  auto_init   = true
  topics      = ["dog-tag-${var.dog_tag}"]
}

resource "github_repository_file" "manifest" {
  repository          = github_repository.web.name
  file                = "package.json"
  commit_message      = "Add the package manifest"
  overwrite_on_create = true
  content = jsonencode({
    name         = "${var.estate}-web"
    version      = "1.0.0"
    private      = true
    dependencies = { express = "^4.19.2" }
  })
}

resource "github_repository_file" "service" {
  repository          = github_repository.web.name
  file                = "index.js"
  commit_message      = "Add the service"
  overwrite_on_create = true
  content             = <<-EOT
    const express = require("express");

    const app = express();
    app.get("/", (request, response) => response.send("ok"));
    app.listen(80);
  EOT

  depends_on = [github_repository_file.manifest]
}

output "repository" {
  value = github_repository.web.full_name
}
