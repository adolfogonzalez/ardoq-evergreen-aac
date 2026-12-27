variable "environment" {
  description = "Environment name, used in resource names and tags (for example dev, uat, prod)."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9]{1,9}$", var.environment))
    error_message = "environment must be 2-10 lowercase letters or digits, starting with a letter."
  }
}

variable "tags" {
  description = "Tags applied to every Azure resource."
  type        = map(string)
  default     = {}
}

# --- Azure -------------------------------------------------------------------

variable "subscription_id" {
  description = "Azure subscription that holds the API's identity and Redis."
  type        = string
}

variable "location" {
  description = "Azure region for the identity, Redis and its private endpoint."
  type        = string
}

variable "resource_group_name" {
  description = "Existing resource group for the identity, Redis and its private endpoint."
  type        = string
}

variable "private_endpoint_subnet_id" {
  description = "Subnet for Redis's private endpoint; it must be reachable from the AKS pods."
  type        = string
}

variable "redis_private_dns_zone_id" {
  description = "Existing privatelink.redis.azure.net private DNS zone, linked to the AKS virtual network."
  type        = string
}

variable "redis_sku_name" {
  description = "Azure Managed Redis SKU. Jobs and idempotency records are small; the smallest Balanced size is enough."
  type        = string
  default     = "Balanced_B0"
}

variable "redis_high_availability" {
  description = "Replicate Redis across zones. Keep true outside DEV: jobs and idempotency records live only there."
  type        = bool
  default     = true
}

variable "apim_name" {
  description = "API Management instance that holds the engine's named values."
  type        = string
}

variable "apim_resource_group_name" {
  description = "Resource group of the API Management instance."
  type        = string
}

# --- AKS ---------------------------------------------------------------------

variable "aks_cluster_name" {
  description = "Existing AKS cluster, with the OIDC issuer and workload identity enabled."
  type        = string
}

variable "aks_resource_group_name" {
  description = "Resource group of the AKS cluster."
  type        = string
}

variable "kubeconfig_path" {
  description = "Kubeconfig for the cluster (az aks get-credentials, then kubelogin convert-kubeconfig -l azurecli)."
  type        = string
  default     = "~/.kube/config"
}

variable "kube_context" {
  description = "Kubeconfig context for the cluster."
  type        = string
}

variable "namespace" {
  description = "Kubernetes namespace for the API."
  type        = string
  default     = "ardoq-sync"
}

variable "ingress_namespace" {
  description = "Namespace of the ingress controller that API Management reaches; the only allowed source of API traffic."
  type        = string
}

variable "api_image" {
  description = "API container image, pinned by digest (registry/ardoq-sync-api@sha256:...)."
  type        = string

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.api_image))
    error_message = "api_image must be pinned by digest (...@sha256:<64 hex digits>)."
  }
}

variable "api_replicas" {
  description = "API replicas. Two or more keep the API up during node maintenance."
  type        = number
  default     = 2

  validation {
    condition     = var.api_replicas >= 1 && var.api_replicas <= 10
    error_message = "api_replicas must be between 1 and 10."
  }
}

# --- API settings (docs/api/README.md, Configuration) ------------------------

variable "tenant_id" {
  description = "Entra ID tenant of the API's app registration and of the sync's service principal."
  type        = string

  # Written into the gateway's policy XML and into URLs, so it is a GUID or nothing.
  validation {
    condition     = can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", var.tenant_id))
    error_message = "tenant_id must be a GUID."
  }
}

variable "api_jwt_audience" {
  description = "ARDOQ_API_JWT_AUDIENCE: the audience of the tokens the API and the gateway accept. The issuer set here is the v2.0 one, and a v2.0 token's audience is the application (client) ID of the API's app registration, not its Application ID URI (Runbook 11, step 1)."
  type        = string

  # Written into the gateway's policy XML: a URI or a GUID, with no character XML reads.
  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9:/._-]{0,254}$", var.api_jwt_audience))
    error_message = "api_jwt_audience must be an application ID or an Application ID URI, of letters, digits and : / . _ - only."
  }
}

variable "api_egress_tcp_ports" {
  description = "TCP ports the API's pods may connect out to: HTTPS (Entra ID, Databricks, log shipping) and Azure Managed Redis. Add the port of anything else the API is configured to call. Port 5432 is added to these while api_serving_store is lakebase; api_egress_cidrs must then cover the addresses of the Lakebase endpoint."
  type        = list(number)
  default     = [443, 10000]

  validation {
    condition     = alltrue([for port in var.api_egress_tcp_ports : port >= 1 && port <= 65535])
    error_message = "api_egress_tcp_ports must hold TCP port numbers."
  }
}

variable "api_egress_cidrs" {
  description = "IPv4 CIDRs the API's pods may connect out to on api_egress_tcp_ports. Defaults to 0.0.0.0/0 with Azure IMDS (169.254.169.254/32) and WireServer (168.63.129.16/32) excluded; pin to private endpoint and service-tag CIDRs where known."
  type        = list(string)
  default     = ["0.0.0.0/0"]

  validation {
    condition = (
      length(var.api_egress_cidrs) > 0 &&
      alltrue([
        for cidr in var.api_egress_cidrs :
        can(regex("^((0|[1-9][0-9]{0,2})\\.){3}(0|[1-9][0-9]{0,2})/(0|[1-9][0-9]?)$", cidr)) &&
        can(cidrhost(cidr, 0)) &&
        !(endswith(cidr, "/32") && contains(["169.254.169.254", "168.63.129.16"], try(cidrhost(cidr, 0), "")))
      ])
    )
    error_message = "api_egress_cidrs must be a non-empty list of IPv4 CIDRs written without leading zeros and must not allow 169.254.169.254/32 or 168.63.129.16/32."
  }
}

variable "api_dns_resolver_cidrs" {
  description = "Addresses, besides the CoreDNS pods, that the API's pods may send DNS queries to. Defaults to the two addresses AKS LocalDNS answers on; set to [] on a cluster without a node-local resolver."
  type        = list(string)
  default     = ["169.254.10.10/32", "169.254.10.11/32"]

  validation {
    condition = alltrue([
      for cidr in var.api_dns_resolver_cidrs :
      can(regex("^((0|[1-9][0-9]{0,2})\\.){3}(0|[1-9][0-9]{0,2})/32$", cidr)) &&
      can(cidrhost(cidr, 0)) &&
      !contains(["169.254.169.254", "168.63.129.16"], try(cidrhost(cidr, 0), ""))
    ])
    error_message = "api_dns_resolver_cidrs must hold single IPv4 addresses (/32) written without leading zeros, and neither 169.254.169.254 nor 168.63.129.16."
  }
}

variable "api_hostname" {
  description = "Host name the ingress serves the API on; API Management's backend."
  type        = string
}

variable "ingress_class_name" {
  description = "Ingress class of the controller API Management reaches."
  type        = string
}

variable "ingress_tls_secret_name" {
  description = "Existing TLS secret in the API's namespace with the certificate for api_hostname."
  type        = string
}

variable "apim_rate_limit_per_minute" {
  description = "Calls per minute per caller at API Management: per token subject, and per client address for the public probes. The API repeats its own limit."
  type        = number
  default     = 600
}

variable "api_trusted_proxies" {
  description = "ARDOQ_API_TRUSTED_PROXIES: addresses whose X-Forwarded-* headers are trusted (the ingress controller)."
  type        = string
}

variable "workspace_ids" {
  description = "ARDOQ_API_WORKSPACE_IDS: workspaces the API may back up and archive (purgeable ones are included)."
  type        = list(string)
  default     = []

  validation {
    condition     = length(var.workspace_ids) <= 100 && alltrue([for id in var.workspace_ids : can(regex("^[A-Za-z0-9_-]{1,128}$", id))])
    error_message = "workspace_ids takes at most 100 IDs of letters, digits, '-' and '_'."
  }
}

variable "purgeable_workspace_ids" {
  description = "ARDOQ_API_PURGEABLE_WORKSPACE_IDS: workspaces the API may purge, delete and restore. Empty allows none."
  type        = list(string)
  default     = []

  validation {
    condition     = length(var.purgeable_workspace_ids) <= 100 && alltrue([for id in var.purgeable_workspace_ids : can(regex("^[A-Za-z0-9_-]{1,128}$", id))])
    error_message = "purgeable_workspace_ids takes at most 100 IDs of letters, digits, '-' and '_'."
  }
}

variable "job_poll_seconds" {
  description = "ARDOQ_API_JOB_POLL_SECONDS: how often a job polls its Databricks run (5-300)."
  type        = number
  default     = 15
}

variable "review_pack_seconds" {
  description = "ARDOQ_API_REVIEW_PACK_SECONDS: how long the views are given to answer one review pack of an application before its reads are stopped and the caller is told so (5-300, ADR 0078)."
  type        = number
  default     = 60

  validation {
    condition     = var.review_pack_seconds >= 5 && var.review_pack_seconds <= 300 && floor(var.review_pack_seconds) == var.review_pack_seconds
    error_message = "review_pack_seconds must be a whole number of seconds from 5 to 300."
  }
}

variable "publish_target" {
  description = "ARDOQ_API_PUBLISH_TARGET: where the deployment publishes its model (ADR 0072). \"ardoq\", the default, changes nothing. \"none\" is a deployment with no Ardoq environment: the API then refuses workspace backups, restores, purges, deletions and archives, the IriusRisk library migration and the Ardoq readiness result. Give it the value the sync's PUBLISH_TARGET named value holds; the bootstrap writes both from ardoq.publishTarget."
  type        = string
  default     = "ardoq"

  validation {
    condition     = contains(["ardoq", "none"], var.publish_target)
    error_message = "publish_target must be \"ardoq\" or \"none\"."
  }
}

variable "api_expose_mcp" {
  description = "ARDOQ_API_EXPOSE_MCP: serve the read-only MCP endpoint, POST /api/v1/mcp, and, with the canonical model on, let the API read the Gold views its tools query (ADR 0028). Off by default."
  type        = bool
  default     = false
}

variable "lakebase_serving_enabled" {
  description = "Provision the copy of the API's views in Lakebase Postgres (ADR 0057): a Lakebase project whose endpoint scales to zero, one synced table for each view the API reads, the job that refreshes them after each sync and canonical run, and the API identity's Postgres role. Turn it on only after the sync, and with the canonical model the canonical job, has run once: the views must exist to be copied. The API still reads the SQL warehouse until api_serving_store says lakebase."
  type        = bool
  default     = false
}

variable "api_serving_store" {
  description = "ARDOQ_API_SERVING_STORE: warehouse (the default) reads the Unity Catalog views through the SQL warehouse; lakebase reads their copy in Lakebase Postgres and falls back to the warehouse whenever the copy is unreachable, incomplete or too old (ADR 0057). lakebase needs lakebase_serving_enabled and the Postgres grants of Runbook 32."
  type        = string
  default     = "warehouse"

  validation {
    condition     = contains(["warehouse", "lakebase"], var.api_serving_store)
    error_message = "api_serving_store must be warehouse or lakebase."
  }
}

variable "lakebase_synced_schema" {
  description = "The Unity Catalog schema, in unity_catalog_catalog, that the synced tables are registered in. It is created here, and its name is also the Postgres schema that holds the copy."
  type        = string
  default     = "ardoq_serving"

  validation {
    condition     = can(regex("^[a-z_][a-z0-9_]{0,62}$", var.lakebase_synced_schema))
    error_message = "lakebase_synced_schema must be a lowercase name of letters, digits and underscores."
  }
}

variable "lakebase_database" {
  description = "The Postgres database of the Lakebase project that holds the copy (ARDOQ_API_LAKEBASE_DATABASE)."
  type        = string
  default     = "databricks_postgres"

  validation {
    condition     = can(regex("^[a-z_][a-z0-9_]{0,62}$", var.lakebase_database))
    error_message = "lakebase_database must be a lowercase name of letters, digits and underscores."
  }
}

variable "lakebase_min_compute_units" {
  description = "The smallest size of the Lakebase endpoint, in compute units; 0.5 is the smallest there is."
  type        = number
  default     = 0.5

  validation {
    condition     = var.lakebase_min_compute_units >= 0.5
    error_message = "lakebase_min_compute_units must be at least 0.5."
  }
}

variable "lakebase_max_compute_units" {
  description = "The largest size the Lakebase endpoint scales to, in compute units."
  type        = number
  default     = 2

  validation {
    condition     = var.lakebase_max_compute_units >= 0.5 && var.lakebase_max_compute_units <= 64
    error_message = "lakebase_max_compute_units must be between 0.5 and 64."
  }
}

variable "lakebase_suspend_after_seconds" {
  description = "How long the Lakebase endpoint stays idle before it scales to zero. The first read after that waits for it to wake."
  type        = number
  default     = 300

  validation {
    condition     = var.lakebase_suspend_after_seconds >= 60 && var.lakebase_suspend_after_seconds <= 604800
    error_message = "lakebase_suspend_after_seconds must be between 60 and 604800."
  }
}

variable "lakebase_max_age_seconds" {
  description = "ARDOQ_API_LAKEBASE_MAX_AGE_SECONDS: the age beyond which the API stops reading the copy and reads the warehouse. The default, 26 hours, lets three of the six-hourly scheduled refreshes in a row be missed."
  type        = number
  default     = 93600

  validation {
    condition     = var.lakebase_max_age_seconds >= 60 && var.lakebase_max_age_seconds <= 2592000
    error_message = "lakebase_max_age_seconds must be between 60 and 2592000."
  }
}

variable "forward_api_logs" {
  description = "Forward API logs to Cribl at canonical_cribl_ingest_url, with the token in the api_cribl_token_secret Kubernetes Secret. The API is never given API Management."
  type        = bool
  default     = false
}

variable "api_cribl_token_secret" {
  description = "Name of a Kubernetes Secret in the API namespace whose CRIBL_AUTH_TOKEN key holds the API's Cribl HEC token, with forward_api_logs. Created by the operator; Terraform references it and never reads it."
  type        = string
  default     = "ardoq-sync-api-cribl"

  validation {
    condition     = can(regex("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$", var.api_cribl_token_secret))
    error_message = "api_cribl_token_secret must be a Kubernetes object name."
  }
}

variable "api_cribl_log_level" {
  description = "Lowest level the API forwards to Cribl: DEBUG, INFO, WARNING or ERROR."
  type        = string
  default     = "INFO"

  validation {
    condition     = contains(["DEBUG", "INFO", "WARNING", "ERROR"], var.api_cribl_log_level)
    error_message = "api_cribl_log_level must be DEBUG, INFO, WARNING or ERROR."
  }
}

# --- Databricks --------------------------------------------------------------

variable "databricks_host" {
  description = "Azure Databricks workspace URL (https://adb-<id>.<n>.azuredatabricks.net)."
  type        = string
}

variable "unity_catalog_catalog" {
  description = "Catalog that holds the sync's schema (UNITY_CATALOG_CATALOG)."
  type        = string
}

variable "unity_catalog_schema" {
  description = "Schema that holds the consumer views (UNITY_CATALOG_SCHEMA)."
  type        = string
}

variable "wheel_path" {
  description = "The ardoq-sync wheel in a Unity Catalog volume (/Volumes/<catalog>/<schema>/<volume>/ardoq_sync-<version>-py3-none-any.whl)."
  type        = string

  validation {
    condition     = can(regex("^/Volumes/[^/]+/[^/]+/[^/]+/.+\\.whl$", var.wheel_path))
    error_message = "wheel_path must be a .whl file in a Unity Catalog volume."
  }
}

variable "spark_version" {
  description = "Databricks Runtime for the job cluster, for example 16.4.x-scala2.12 (an LTS with Python 3.12)."
  type        = string
}

variable "node_type_id" {
  description = "VM size for the single-node job cluster."
  type        = string
  default     = "Standard_D4ds_v5"
}

variable "sync_service_principal_application_id" {
  description = "Entra application (client) ID of the sync's service principal: the job's run-as identity, with APIM access (Runbook 1) and the grants of Runbook 12."
  type        = string
}

variable "secret_scope" {
  description = "Databricks secret scope that holds the sync service principal's client secret."
  type        = string
}

variable "client_secret_key" {
  description = "Key of the sync service principal's client secret in secret_scope. Terraform references it and never reads it."
  type        = string
  default     = "sync-client-secret"
}

variable "connector_packages" {
  description = "PyPI requirements for the enabled connectors, installed beside the wheel (pyproject.toml's optional extras)."
  type        = list(string)
  default = [
    "azure-mgmt-resourcegraph>=8,<9",
    "boto3>=1.34,<2",
    "google-cloud-asset>=3.20,<5",
    "google-auth>=2.28,<3",
    "oci>=2.120,<3",
    "SQLAlchemy>=2,<3",
  ]
}

variable "job_admin_group" {
  description = "Workspace group that keeps CAN_MANAGE on the job and the API's warehouse (Terraform's permissions are authoritative)."
  type        = string
}

variable "failure_notification_emails" {
  description = "Addresses notified when a run of the sync job fails."
  type        = list(string)
  default     = []
}

variable "schedule_paused" {
  description = "Pause the 00/06/12/18 UTC schedule (for example while --continuous is being stopped)."
  type        = bool
  default     = false
}

# --- Canonical data model (ADR 0015) -----------------------------------------

variable "enable_canonical_medallion_dag" {
  description = "Provision the canonical data model: its own identity and warehouse, its five schemas, the survivorship pipeline, the five-task canonical job, and the grants of its readers and stewards. Also sets CANONICAL_EXECUTION to job, so the sync only stages records for the job. The sync stages nothing unless feature.canonical_data_model.enabled is on; the job reads no flag."
  type        = bool
  default     = false
}

variable "canonical_survivorship_on_pipeline" {
  description = "Run Task 4's survivorship snapshot on a serverless Lakeflow pipeline (sets DATABRICKS_DLT_PIPELINE_ID); false computes it on the SQL warehouse."
  type        = bool
  default     = true
}

variable "dbfs_base_path" {
  description = "The sync's DBFS_BASE_PATH. With enable_canonical_medallion_dag and no canonical_stage_path, it must be a Unity Catalog volume path (/Volumes/<catalog>/<schema>/<volume>[/...]) separate from wheel_path's volume."
  type        = string
  default     = ""

  validation {
    condition     = var.dbfs_base_path == "" || can(regex("^/[^ ]*[^/ ]$", var.dbfs_base_path))
    error_message = "dbfs_base_path must be an absolute path without a trailing slash; the canonical job needs it under /Volumes/."
  }
}

variable "canonical_stage_path" {
  description = "Dedicated Unity Catalog volume path (/Volumes/<catalog>/<schema>/<volume>[/...]) where the sync stages records for the canonical job (CANONICAL_STAGE_PATH). When set, the canonical identity gets READ_VOLUME and WRITE_VOLUME only on this volume, keeping the sync's dbfs_base_path state and backups private."
  type        = string
  default     = ""

  validation {
    condition     = var.canonical_stage_path == "" || can(regex("^/Volumes/[^/]+/[^/]+/[^/]+(/[^ ]*[^/ ])?$", var.canonical_stage_path))
    error_message = "canonical_stage_path must be a Unity Catalog volume path (/Volumes/<catalog>/<schema>/<volume>[/...]) without a trailing slash."
  }
}

variable "canonical_schemas" {
  description = "The five canonical schemas in unity_catalog_catalog; they must equal the CANONICAL_SCHEMA_* named values the sync reads."
  type = object({
    bronze           = optional(string, "01_bronze_raw")
    silver_cleansed  = optional(string, "02_silver_cleansed")
    silver_identity  = optional(string, "02b_silver_identity")
    silver_canonical = optional(string, "03_silver_canonical")
    gold             = optional(string, "04_gold_architecture")
  })
  default = {}

  validation {
    condition = alltrue([
      for name in values(var.canonical_schemas) :
      can(regex("^[a-z0-9_]{1,255}$", name)) && !can(regex("^[0-9]+$", name))
    ]) && length(distinct(values(var.canonical_schemas))) == 5
    error_message = "Each canonical schema is 1-255 lowercase letters, digits and underscores, not only digits, and the five differ."
  }
}

variable "canonical_survivorship_registry" {
  description = "Overrides of CANONICAL_SURVIVORSHIP_REGISTRY for the canonical job and its pipeline, as JSON; empty uses the defaults. The sync's named value applies only with CANONICAL_EXECUTION sync."
  type        = string
  default     = ""

  validation {
    condition     = var.canonical_survivorship_registry == "" || can(jsondecode(var.canonical_survivorship_registry))
    error_message = "canonical_survivorship_registry must be JSON."
  }
}

variable "canonical_match_registry" {
  description = "Overrides of CANONICAL_MATCH_REGISTRY for the canonical job, as JSON; empty uses the defaults. The sync's named value applies only with CANONICAL_EXECUTION sync."
  type        = string
  default     = ""

  validation {
    condition     = var.canonical_match_registry == "" || can(jsondecode(var.canonical_match_registry))
    error_message = "canonical_match_registry must be JSON."
  }
}

variable "read_model_masking_secret_scope" {
  description = "Secret scope holding only the masking key of a DEV or QA deployment (sets READ_MODEL_MASKING_SECRET_SCOPE; ADR 0061). Empty publishes the views unmasked. The sync and the canonical job are given READ on it, to write the masked rows of the views, and no reader is. The key is never given to Terraform, only where it is: the bootstrap's --ensure-masking-key makes the scope and the key."
  type        = string
  default     = ""

  validation {
    condition     = var.read_model_masking_secret_scope == "" || can(regex("^[A-Za-z0-9_.-]{1,128}$", var.read_model_masking_secret_scope))
    error_message = "read_model_masking_secret_scope is 1-128 letters, digits, '.', '-' or '_'."
  }
}

variable "read_model_masking_secret_key" {
  description = "Key, in read_model_masking_secret_scope, of the masking key: 64 hexadecimal digits, the same the sync reads as ARDOQ_MASKING_KEY (sets READ_MODEL_MASKING_SECRET_KEY). Set with the scope or not at all."
  type        = string
  default     = ""

  validation {
    condition     = var.read_model_masking_secret_key == "" || can(regex("^[A-Za-z0-9_.-]{1,128}$", var.read_model_masking_secret_key))
    error_message = "read_model_masking_secret_key is 1-128 letters, digits, '.', '-' or '_'."
  }

  validation {
    condition     = (var.read_model_masking_secret_key == "") == (var.read_model_masking_secret_scope == "")
    error_message = "Set read_model_masking_secret_scope and read_model_masking_secret_key together."
  }
}

variable "read_model_unmasked_group" {
  description = "Account group whose members read the published views unmasked; everyone else is served their masked rows (sets READ_MODEL_UNMASKED_GROUP). Required with the masking secret; the sync's and the canonical job's own identities must be members, since they read the views they publish."
  type        = string
  default     = ""

  validation {
    condition     = var.read_model_unmasked_group == "" || can(regex("^[A-Za-z0-9_.-][A-Za-z0-9 _.-]{0,127}$", var.read_model_unmasked_group))
    error_message = "read_model_unmasked_group is 1-128 letters, digits, spaces, '.', '-' or '_'."
  }

  validation {
    condition     = (var.read_model_unmasked_group == "") == (var.read_model_masking_secret_scope == "")
    error_message = "Set read_model_unmasked_group with read_model_masking_secret_scope and read_model_masking_secret_key, or none of the three: the job reads its own views and must be a member."
  }
}

variable "masking_public_domains" {
  description = "Public domains, beyond those built in, whose hosts a masked deployment shows as they are written, in Ardoq and in the published views alike (sets ARDOQ_MASKING_PUBLIC_DOMAINS for the canonical job; the sync reads the same list as an API Management named value). Each is a domain name of two labels or more and no public suffix such as co.uk, and every host under it is kept (ADR 0061)."
  type        = list(string)
  default     = []

  validation {
    condition = length(var.masking_public_domains) <= 200 && alltrue([
      for domain in var.masking_public_domains : (
        can(regex("^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.){1,8}[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$", domain))
        && !can(regex("^(?i)(co|com|net|org|gov|ac|edu)\\.[a-z]{2}$", domain))
      )
    ])
    error_message = "masking_public_domains holds at most 200 domain names, each of two labels or more, such as vendor.example, and none a public suffix such as co.uk, under which every host of a country would be kept."
  }
}

variable "read_model_masking_removed" {
  description = "Tells the canonical job that the masking of this deployment's views was taken away on purpose (sets READ_MODEL_MASKING_REMOVED; ADR 0061). Without it, a job that finds a Gold view masked and holds no masking secret refuses to publish the view unmasked. Never set with read_model_masking_secret_scope."
  type        = bool
  default     = false

  validation {
    condition     = !(var.read_model_masking_removed && var.read_model_masking_secret_scope != "")
    error_message = "read_model_masking_removed says the masking was taken away: unset read_model_masking_secret_scope, read_model_masking_secret_key and read_model_unmasked_group with it."
  }
}

variable "canonical_stale_discovery_days" {
  description = "Days since ServiceNow Discovery last saw a CI after which data quality reports it as stale (ADR 0023)."
  type        = number
  default     = 14

  validation {
    condition     = var.canonical_stale_discovery_days >= 1 && var.canonical_stale_discovery_days <= 3650 && floor(var.canonical_stale_discovery_days) == var.canonical_stale_discovery_days
    error_message = "canonical_stale_discovery_days must be a whole number of days from 1 to 3650."
  }
}

variable "canonical_rotation_retention_days" {
  description = "Days a row of the placement and rotation ledgers is kept before the canonical job deletes it (ADR 0033). The default is seven years."
  type        = number
  default     = 2555

  validation {
    condition     = var.canonical_rotation_retention_days >= 365 && var.canonical_rotation_retention_days <= 3650 && floor(var.canonical_rotation_retention_days) == var.canonical_rotation_retention_days
    error_message = "canonical_rotation_retention_days must be a whole number of days from 365 to 3650."
  }
}

variable "canonical_rotation_sla_days" {
  description = "Days within which an application must change site before its rotation is overdue (ADR 0033)."
  type        = number
  default     = 365

  validation {
    condition     = var.canonical_rotation_sla_days >= 30 && var.canonical_rotation_sla_days <= 730 && floor(var.canonical_rotation_sla_days) == var.canonical_rotation_sla_days
    error_message = "canonical_rotation_sla_days must be a whole number of days from 30 to 730."
  }
}

variable "canonical_rotation_tier1_sla_days" {
  description = "Days within which a tier 1 or critical application must change site before its rotation is overdue (ADR 0033)."
  type        = number
  default     = 180

  validation {
    condition     = var.canonical_rotation_tier1_sla_days >= 30 && var.canonical_rotation_tier1_sla_days <= 730 && floor(var.canonical_rotation_tier1_sla_days) == var.canonical_rotation_tier1_sla_days
    error_message = "canonical_rotation_tier1_sla_days must be a whole number of days from 30 to 730."
  }
}

variable "canonical_rotation_min_soak_hours" {
  description = "Hours a rotation must hold at its destination to count, unless the application declares its own (ADR 0033)."
  type        = number
  default     = 4

  validation {
    condition     = var.canonical_rotation_min_soak_hours >= 0 && var.canonical_rotation_min_soak_hours <= 720 && floor(var.canonical_rotation_min_soak_hours) == var.canonical_rotation_min_soak_hours
    error_message = "canonical_rotation_min_soak_hours must be a whole number of hours from 0 to 720."
  }
}

variable "canonical_service_principal_application_id" {
  description = "Entra application (client) ID of the canonical job's own service principal: the run-as identity of the job and its pipeline. It needs no API Management access and must not be the sync's. Required with enable_canonical_medallion_dag."
  type        = string
  default     = ""

  validation {
    condition     = var.canonical_service_principal_application_id == "" || can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", var.canonical_service_principal_application_id))
    error_message = "canonical_service_principal_application_id must be an application (client) ID."
  }
}

variable "canonical_secret_scope" {
  description = "Databricks secret scope that holds only the canonical service principal's secrets, never secret_scope: READ on a scope reads every secret in it. Terraform gives the canonical identity READ on it. Required with enable_canonical_medallion_dag."
  type        = string
  default     = ""
}

variable "canonical_client_secret_key" {
  description = "Key of the canonical service principal's client secret in canonical_secret_scope. Terraform references it and never reads it."
  type        = string
  default     = "canonical-client-secret"
}

variable "canonical_cribl_ingest_url" {
  description = "CRIBL_INGEST_URL for the canonical job's logs and audit events, and for the API's with forward_api_logs; empty forwards nothing. Needs canonical_cribl_token_key."
  type        = string
  default     = ""
}

variable "canonical_signing_key_key" {
  description = "Key in canonical_secret_scope of the canonical job's own evidence signing key (CANONICAL_EVIDENCE_SIGNING_KEY), never the sync's HMAC_SALT_KEY. Required with the job. Terraform references it and never reads it."
  type        = string
  default     = ""
}

variable "canonical_cribl_token_key" {
  description = "Key of a Cribl HEC token in canonical_secret_scope, for canonical_cribl_ingest_url. Terraform references it and never reads it."
  type        = string
  default     = ""
}

variable "canonical_steward_groups" {
  description = "Entra ID groups of the stewards who record and remove exclusions in entity_match_exclusions (Runbook 19). They get SELECT and MODIFY on that table and nothing else of the identity layer."
  type        = list(string)
  default     = []
}

variable "canonical_consumer_groups" {
  description = "Entra ID groups that may read vw_canonical_entity_current and vw_fact_entity_relationships_current."
  type        = list(string)
  default     = []
}

variable "canonical_exposure_reader_groups" {
  description = "Entra ID groups that may read vw_fact_entity_exposures_current, which says which systems are exposed to which vulnerabilities, and with it the vulnerability response view, the two cloud security findings views, the cloud network view (vw_cloud_network_current), the three VMware views (vw_vmware_machines_current, vw_vmware_installed_software_current and vw_vmware_dependencies_current), which name guest operating systems, installed software and the connections between servers, the data flow detail (vw_data_flows_current), which holds the addresses, host names, ports and processes a connection was observed with, the software installed on the machines of an application (vw_application_installed_software_current), and the hosting, internet exposure and identity privilege details (vw_hosting_current, vw_internet_exposure_current and vw_identity_privilege_current), which hold accounts, addresses, host names and identities."
  type        = list(string)
  default     = []
}

variable "genie_arb_groups" {
  description = "Entra ID groups of the Architecture Review Board's Genie space; each gets SELECT on exactly what the space reads (python -m ardoq_sync.canonical.genie_ontology --persona arb)."
  type        = list(string)
  default     = []
}

variable "genie_product_owner_groups" {
  description = "Entra ID groups of the product owners' Genie space. They are exposure readers too: the space reads vw_fact_entity_exposures_current and v_evidence_threat_exposures."
  type        = list(string)
  default     = []
}

variable "genie_business_owner_groups" {
  description = "Entra ID groups of the business owners' Genie space."
  type        = list(string)
  default     = []
}

variable "genie_c_suite_groups" {
  description = "Entra ID groups of the C-suite's Genie space."
  type        = list(string)
  default     = []
}
