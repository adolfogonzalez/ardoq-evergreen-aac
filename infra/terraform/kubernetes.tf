# The API on AKS: workload identity, restricted pods, and ingress only from
# the ingress controller that API Management reaches.

resource "random_password" "cursor_secret" {
  length  = 64
  special = false
}

resource "kubernetes_namespace_v1" "api" {
  metadata {
    name = var.namespace
    labels = {
      "pod-security.kubernetes.io/enforce" = "restricted"
    }
  }
}

resource "kubernetes_service_account_v1" "api" {
  metadata {
    name      = local.service_account_name
    namespace = kubernetes_namespace_v1.api.metadata[0].name
    labels    = local.api_labels
    annotations = {
      "azure.workload.identity/client-id" = azurerm_user_assigned_identity.api.client_id
    }
  }
  automount_service_account_token = false
}

resource "kubernetes_config_map_v1" "api" {
  metadata {
    name      = "ardoq-sync-api"
    namespace = kubernetes_namespace_v1.api.metadata[0].name
    labels    = local.api_labels
  }

  data = merge(
    {
      ARDOQ_API_JWT_ISSUER              = "https://login.microsoftonline.com/${var.tenant_id}/v2.0"
      ARDOQ_API_JWT_AUDIENCE            = var.api_jwt_audience
      ARDOQ_API_JWKS_URL                = "https://login.microsoftonline.com/${var.tenant_id}/discovery/v2.0/keys"
      ARDOQ_API_TRUSTED_PROXIES         = var.api_trusted_proxies
      ARDOQ_API_REDIS_URL               = "rediss://${azurerm_managed_redis.api.hostname}:10000"
      ARDOQ_API_REDIS_AUTH              = "entra"
      ARDOQ_API_DATABRICKS_HOST         = var.databricks_host
      ARDOQ_API_SYNC_JOB_ID             = databricks_job.sync.id
      ARDOQ_API_SQL_WAREHOUSE_ID        = databricks_sql_endpoint.api.id
      ARDOQ_API_UNITY_CATALOG_SCHEMA    = "${var.unity_catalog_catalog}.${var.unity_catalog_schema}"
      ARDOQ_API_WORKSPACE_IDS           = join(",", var.workspace_ids)
      ARDOQ_API_PURGEABLE_WORKSPACE_IDS = join(",", var.purgeable_workspace_ids)
      ARDOQ_API_JOB_POLL_SECONDS        = tostring(var.job_poll_seconds)
      ARDOQ_API_REVIEW_PACK_SECONDS     = tostring(var.review_pack_seconds)
    },
    # The canonical Gold schema, for the data quality exceptions (ADR 0023).
    local.canonical_enabled ? {
      ARDOQ_API_CANONICAL_GOLD_SCHEMA = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}"
    } : {},
    # A deployment with no Ardoq environment (ADR 0072): the API refuses what
    # is done in Ardoq. Left out where the target is Ardoq, as before.
    var.publish_target == "none" ? {
      ARDOQ_API_PUBLISH_TARGET = "none"
    } : {},
    # The read-only MCP endpoint (ADR 0028); the route does not exist without it.
    var.api_expose_mcp ? {
      ARDOQ_API_EXPOSE_MCP = "true"
    } : {},
    # The copy of the views in Lakebase Postgres (ADR 0057). No credential is
    # among these: the API mints one each hour as its Databricks identity.
    var.api_serving_store == "lakebase" ? {
      ARDOQ_API_SERVING_STORE            = "lakebase"
      ARDOQ_API_LAKEBASE_HOST            = one(databricks_postgres_endpoint.serving[*].status.hosts.host)
      ARDOQ_API_LAKEBASE_ENDPOINT        = one(databricks_postgres_endpoint.serving[*].name)
      ARDOQ_API_LAKEBASE_DATABASE        = var.lakebase_database
      ARDOQ_API_LAKEBASE_ROLE            = databricks_service_principal.api.application_id
      ARDOQ_API_LAKEBASE_SCHEMA          = local.lakebase_synced_schema
      ARDOQ_API_LAKEBASE_MAX_AGE_SECONDS = tostring(var.lakebase_max_age_seconds)
      # The certificate authorities the Postgres connection verifies the server
      # against, named so that nothing depends on where a library looks: the
      # driver's own OpenSSL looks in a directory the image does not have.
      SSL_CERT_FILE = "/etc/ssl/certs/ca-certificates.crt"
    } : {},
    # The API's own Cribl settings; its token is in a Secret of its own. The API is
    # never given API Management, whose named values include every engine secret.
    var.forward_api_logs ? {
      CRIBL_INGEST_URL = var.canonical_cribl_ingest_url
      CRIBL_LOG_LEVEL  = var.api_cribl_log_level
    } : {},
  )

  lifecycle {
    precondition {
      condition     = var.api_serving_store != "lakebase" || var.lakebase_serving_enabled
      error_message = "api_serving_store = lakebase needs lakebase_serving_enabled, which provisions the copy it reads."
    }
    precondition {
      condition     = !var.forward_api_logs || var.canonical_cribl_ingest_url != ""
      error_message = "forward_api_logs needs canonical_cribl_ingest_url, the Cribl URL the API forwards to."
    }
  }
}

# The cursor-signing key. It is in Terraform state, which must therefore be
# kept in an access-restricted, encrypted backend.
resource "kubernetes_secret_v1" "api" {
  metadata {
    name      = "ardoq-sync-api"
    namespace = kubernetes_namespace_v1.api.metadata[0].name
    labels    = local.api_labels
  }

  data = {
    ARDOQ_API_CURSOR_SECRET = random_password.cursor_secret.result
  }
}

resource "kubernetes_deployment_v1" "api" {
  metadata {
    name      = "ardoq-sync-api"
    namespace = kubernetes_namespace_v1.api.metadata[0].name
    labels    = local.api_labels
  }

  spec {
    replicas = var.api_replicas

    selector {
      match_labels = local.api_labels
    }

    template {
      metadata {
        labels = merge(local.api_labels, {
          "azure.workload.identity/use" = "true"
        })
        annotations = {
          # Restart pods when their settings change.
          "checksum/config" = sha256(jsonencode(kubernetes_config_map_v1.api.data))
        }
      }

      spec {
        service_account_name             = kubernetes_service_account_v1.api.metadata[0].name
        automount_service_account_token  = false
        termination_grace_period_seconds = 30

        security_context {
          run_as_non_root = true
          run_as_user     = 10001
          run_as_group    = 10001
          fs_group        = 10001
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        topology_spread_constraint {
          max_skew           = 1
          topology_key       = "kubernetes.io/hostname"
          when_unsatisfiable = "ScheduleAnyway"
          label_selector {
            match_labels = local.api_labels
          }
        }

        container {
          name  = "api"
          image = var.api_image

          port {
            name           = "http"
            container_port = 8080
          }

          env_from {
            config_map_ref {
              name = kubernetes_config_map_v1.api.metadata[0].name
            }
          }

          env_from {
            secret_ref {
              name = kubernetes_secret_v1.api.metadata[0].name
            }
          }

          # Created by the operator in the API namespace; Terraform references it and
          # never reads the token.
          dynamic "env" {
            for_each = var.forward_api_logs ? [var.api_cribl_token_secret] : []
            content {
              name = "CRIBL_AUTH_TOKEN"
              value_from {
                secret_key_ref {
                  name = env.value
                  key  = "CRIBL_AUTH_TOKEN"
                }
              }
            }
          }

          resources {
            requests = {
              cpu    = "250m"
              memory = "256Mi"
            }
            limits = {
              memory = "512Mi"
            }
          }

          liveness_probe {
            http_get {
              path = "/healthz"
              port = "http"
            }
            period_seconds    = 20
            failure_threshold = 3
          }

          readiness_probe {
            http_get {
              path = "/readyz"
              port = "http"
            }
            period_seconds    = 10
            failure_threshold = 3
          }

          # The provider sends runAsNonRoot=false for a container block that
          # leaves it out, and the namespace's restricted policy then refuses
          # the pod whatever the pod-level setting says.
          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            run_as_non_root            = true
            capabilities {
              drop = ["ALL"]
            }
          }

          volume_mount {
            name       = "tmp"
            mount_path = "/tmp"
          }
        }

        volume {
          name = "tmp"
          empty_dir {
            size_limit = "64Mi"
          }
        }
      }
    }
  }

  depends_on = [
    azurerm_federated_identity_credential.api,
    azurerm_managed_redis_access_policy_assignment.api,
  ]
}

resource "kubernetes_service_v1" "api" {
  metadata {
    name      = "ardoq-sync-api"
    namespace = kubernetes_namespace_v1.api.metadata[0].name
    labels    = local.api_labels
  }

  spec {
    type     = "ClusterIP"
    selector = local.api_labels

    port {
      name        = "http"
      port        = 80
      target_port = "http"
    }
  }
}

resource "kubernetes_ingress_v1" "api" {
  metadata {
    name      = "ardoq-sync-api"
    namespace = kubernetes_namespace_v1.api.metadata[0].name
    labels    = local.api_labels
  }

  spec {
    ingress_class_name = var.ingress_class_name

    tls {
      hosts       = [var.api_hostname]
      secret_name = var.ingress_tls_secret_name
    }

    rule {
      host = var.api_hostname
      http {
        path {
          path      = "/"
          path_type = "Prefix"
          backend {
            service {
              name = kubernetes_service_v1.api.metadata[0].name
              port {
                name = "http"
              }
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_pod_disruption_budget_v1" "api" {
  metadata {
    name      = "ardoq-sync-api"
    namespace = kubernetes_namespace_v1.api.metadata[0].name
    labels    = local.api_labels
  }

  spec {
    max_unavailable = "1"
    selector {
      match_labels = local.api_labels
    }
  }
}

resource "kubernetes_network_policy_v1" "api" {
  metadata {
    name      = "ardoq-sync-api-ingress"
    namespace = kubernetes_namespace_v1.api.metadata[0].name
    labels    = local.api_labels
  }

  spec {
    pod_selector {
      match_labels = local.api_labels
    }
    policy_types = ["Ingress"]

    ingress {
      from {
        namespace_selector {
          match_labels = {
            "kubernetes.io/metadata.name" = var.ingress_namespace
          }
        }
      }
      ports {
        port     = "8080"
        protocol = "TCP"
      }
    }
  }
}

# What the API's pods may connect out to: the cluster's DNS resolvers, and the destination CIDRs
# and TCP ports of the services the API calls (excluding Azure IMDS and WireServer).
# Kept apart from the ingress policy so either can change without the other. Try it
# in a non-production cluster first: a port or CIDR the API needs and this policy
# lacks is refused.
resource "kubernetes_network_policy_v1" "api_egress" {
  metadata {
    name      = "ardoq-sync-api-egress"
    namespace = kubernetes_namespace_v1.api.metadata[0].name
    labels    = local.api_labels
  }

  spec {
    pod_selector {
      match_labels = local.api_labels
    }
    policy_types = ["Egress"]

    # DNS only to the cluster's resolvers: the CoreDNS pods, and the addresses a
    # node-local resolver answers on. Port 53 to anywhere else would let a pod
    # carry data out in queries to a name server of its choosing.
    egress {
      to {
        namespace_selector {
          match_labels = {
            "kubernetes.io/metadata.name" = "kube-system"
          }
        }
        pod_selector {
          match_labels = {
            "k8s-app" = "kube-dns"
          }
        }
      }
      dynamic "to" {
        for_each = var.api_dns_resolver_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }
      ports {
        port     = "53"
        protocol = "UDP"
      }
      ports {
        port     = "53"
        protocol = "TCP"
      }
    }

    egress {
      dynamic "to" {
        for_each = var.api_egress_cidrs
        content {
          ip_block {
            cidr = to.value
            except = [
              for host in ["169.254.169.254", "168.63.129.16"] :
              "${host}/32"
              if split("/", to.value)[1] != "32" && cidrhost("${host}/${split("/", to.value)[1]}", 0) == cidrhost(to.value, 0)
            ]
          }
        }
      }

      dynamic "ports" {
        # With the Lakebase copy, Postgres as well (ADR 0057): without its port
        # every connection is refused and the warehouse answers every read.
        for_each = distinct(concat(
          var.api_egress_tcp_ports, var.api_serving_store == "lakebase" ? [5432] : []
        ))
        content {
          port     = tostring(ports.value)
          protocol = "TCP"
        }
      }
    }
  }
}
