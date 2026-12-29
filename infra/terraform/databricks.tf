# The sync job that runs every engine operation (ADR 0009), the API's
# warehouse, and the API identity's access to both and to the consumer views.
# Below them, when enable_canonical_medallion_dag is on, the canonical data
# model's identity, warehouse, schemas, pipeline, five-task job and the grants
# of its readers and stewards (ADR 0015).

locals {
  # DefaultAzureCredential's environment credential for the run-as service
  # principal, and the APIM instance its settings come from. The client
  # secret stays in the secret scope; Terraform only names it.
  sync_spark_env = {
    AZURE_TENANT_ID       = var.tenant_id
    AZURE_CLIENT_ID       = var.sync_service_principal_application_id
    AZURE_CLIENT_SECRET   = "{{secrets/${var.secret_scope}/${var.client_secret_key}}}"
    AZURE_SUBSCRIPTION_ID = var.subscription_id
    RESOURCE_GROUP_NAME   = var.apim_resource_group_name
    APIM_SERVICE_NAME     = var.apim_name
  }
}

data "databricks_service_principal" "sync" {
  application_id = var.sync_service_principal_application_id
}

# Without these two entitlements the workspace answers the API with 403,
# whatever it holds on the job and the warehouse: the workspace one for the
# Jobs API, the SQL one for statements on its warehouse.
resource "databricks_service_principal" "api" {
  application_id        = azurerm_user_assigned_identity.api.client_id
  display_name          = "${local.name}-api"
  workspace_access      = true
  databricks_sql_access = true
}

resource "databricks_job" "sync" {
  name        = local.name
  description = "Runs ardoq-sync: the 00/06/12/18 UTC schedule and operations requested through the control-plane API. Managed by Terraform."

  # The lock shared by the schedule and the API (ADR 0009). The API refuses to
  # start against a job that allows more than one run.
  max_concurrent_runs = 1
  timeout_seconds     = 18000

  # A request that races a scheduled run waits instead of being skipped.
  queue {
    enabled = true
  }

  schedule {
    quartz_cron_expression = "0 0 0,6,12,18 * * ?"
    timezone_id            = "UTC"
    pause_status           = var.schedule_paused ? "PAUSED" : "UNPAUSED"
  }

  run_as {
    service_principal_name = data.databricks_service_principal.sync.application_id
  }

  dynamic "parameter" {
    for_each = local.job_parameters
    content {
      name    = parameter.key
      default = parameter.value
    }
  }

  job_cluster {
    job_cluster_key = "sync"

    new_cluster {
      spark_version      = var.spark_version
      node_type_id       = var.node_type_id
      num_workers        = 0
      data_security_mode = "SINGLE_USER"
      single_user_name   = data.databricks_service_principal.sync.application_id

      spark_conf = {
        "spark.databricks.cluster.profile" = "singleNode"
        "spark.master"                     = "local[*]"
      }
      custom_tags = {
        ResourceClass = "SingleNode"
      }

      spark_env_vars = local.sync_spark_env
    }
  }

  task {
    task_key        = "ardoq_sync"
    job_cluster_key = "sync"
    max_retries     = 0

    python_wheel_task {
      package_name = "ardoq-sync"
      entry_point  = "ardoq-sync"
      parameters = flatten([
        for name in keys(local.job_parameters) :
        ["--${replace(name, "_", "-")}", "{{job.parameters.${name}}}"]
      ])
    }

    library {
      whl = var.wheel_path
    }

    dynamic "library" {
      for_each = var.connector_packages
      content {
        pypi {
          package = library.value
        }
      }
    }
  }

  # With the Lakebase copy (ADR 0057), a run ends by refreshing it, whether or
  # not its own work succeeded: a sync that failed after publishing has still
  # changed the views, and the copy must not be left behind them. A refresh
  # that fails fails the run: the alternative is a copy that goes stale with
  # nothing to show for it.
  dynamic "task" {
    for_each = local.lakebase_enabled ? [one(databricks_job.lakebase_refresh[*].id)] : []
    content {
      task_key = "lakebase_refresh"
      run_if   = "ALL_DONE"

      depends_on {
        task_key = "ardoq_sync"
      }

      run_job_task {
        job_id = task.value
      }
    }
  }

  email_notifications {
    on_failure = var.failure_notification_emails
  }

  tags = {
    application = "ardoq-sync"
    environment = var.environment
  }
}

# A warehouse of its own, so the authoritative permissions below cannot strip
# anyone's access to a shared one.
resource "databricks_sql_endpoint" "api" {
  name                      = "${local.name}-api"
  cluster_size              = "2X-Small"
  max_num_clusters          = 1
  auto_stop_mins            = 10
  enable_serverless_compute = true
  warehouse_type            = "PRO"
}

resource "databricks_permissions" "sync_job" {
  job_id = databricks_job.sync.id

  access_control {
    group_name       = var.job_admin_group
    permission_level = "CAN_MANAGE"
  }

  access_control {
    service_principal_name = databricks_service_principal.api.application_id
    permission_level       = "CAN_MANAGE_RUN"
  }
}

resource "databricks_permissions" "api_warehouse" {
  sql_endpoint_id = databricks_sql_endpoint.api.id

  access_control {
    group_name       = var.job_admin_group
    permission_level = "CAN_MANAGE"
  }

  access_control {
    service_principal_name = databricks_service_principal.api.application_id
    permission_level       = "CAN_USE"
  }
}

# databricks_grant adds one principal's privileges and leaves other grants on
# the same object alone.
resource "databricks_grant" "api_catalog" {
  catalog    = var.unity_catalog_catalog
  principal  = databricks_service_principal.api.application_id
  privileges = ["USE_CATALOG"]
}

resource "databricks_grant" "api_schema" {
  schema     = "${var.unity_catalog_catalog}.${var.unity_catalog_schema}"
  principal  = databricks_service_principal.api.application_id
  privileges = ["USE_SCHEMA"]
}

resource "databricks_grant" "api_views" {
  for_each   = toset(local.consumer_views)
  table      = "${var.unity_catalog_catalog}.${var.unity_catalog_schema}.${each.value}"
  principal  = databricks_service_principal.api.application_id
  privileges = ["SELECT"]
}

locals {
  sync_volume_name = try(
    join(".", regex("^/Volumes/([^/]+)/([^/]+)/([^/]+)", var.dbfs_base_path)), ""
  )
  stage_volume_name = try(
    join(
      ".",
      regex(
        "^/Volumes/([^/]+)/([^/]+)/([^/]+)",
        var.canonical_stage_path != "" ? var.canonical_stage_path : var.dbfs_base_path,
      ),
    ),
    "",
  )
  sync_separate_stage_volume = (
    var.enable_canonical_medallion_dag
    && local.stage_volume_name != ""
    && local.stage_volume_name != local.sync_volume_name
  )
  sync_stage_catalogs = local.sync_separate_stage_volume ? toset([
    split(".", local.stage_volume_name)[0]
  ]) : toset([])
  sync_stage_schemas = local.sync_separate_stage_volume ? toset([
    join(".", slice(split(".", local.stage_volume_name), 0, 2))
  ]) : toset([])
  sync_stage_volumes = local.sync_separate_stage_volume ? toset([
    local.stage_volume_name
  ]) : toset([])
}

resource "databricks_grant" "sync_canonical_stage_catalogs" {
  for_each   = local.sync_stage_catalogs
  catalog    = each.value
  principal  = data.databricks_service_principal.sync.application_id
  privileges = ["USE_CATALOG"]
}

resource "databricks_grant" "sync_canonical_stage_schemas" {
  for_each   = local.sync_stage_schemas
  schema     = each.value
  principal  = data.databricks_service_principal.sync.application_id
  privileges = ["USE_SCHEMA"]
}

resource "databricks_grant" "sync_canonical_stage_volumes" {
  for_each   = local.sync_stage_volumes
  volume     = each.value
  principal  = data.databricks_service_principal.sync.application_id
  privileges = ["READ_VOLUME", "WRITE_VOLUME"]
}

# --- Canonical data model (ADR 0015) ------------------------------------------

locals {
  canonical_enabled  = var.enable_canonical_medallion_dag
  canonical_pipeline = var.enable_canonical_medallion_dag && var.canonical_survivorship_on_pipeline
  canonical_schemas = {
    bronze           = var.canonical_schemas.bronze
    silver_cleansed  = var.canonical_schemas.silver_cleansed
    silver_identity  = var.canonical_schemas.silver_identity
    silver_canonical = var.canonical_schemas.silver_canonical
    gold             = var.canonical_schemas.gold
  }
  # DatabricksStore.STAGE_DIRNAME: the sync stages each source's records here.
  canonical_stage_dirname = "canonical_stage"
  # identity_resolution.EXCLUSIONS_TABLE, which stewards write.
  canonical_exclusions_table = "entity_match_exclusions"

  # The five tasks run in order, each after the one before it. With the pipeline,
  # Task 4 is two steps: the pipeline refreshes the survivorship snapshot, then
  # canonical_survivorship_apply MERGEs it into canonical_entity. Without it,
  # canonical_dlt_pipeline computes the snapshot on the SQL warehouse and applies it.
  canonical_tasks = concat(
    [
      { key = "bronze_silver_cleanse", operation = "canonical_cleanse", depends_on = "", pipeline = false },
      { key = "identity_resolution_and_xref", operation = "canonical_identity_xref", depends_on = "bronze_silver_cleanse", pipeline = false },
      { key = "canonical_tombstone_sync", operation = "canonical_tombstone_sync", depends_on = "identity_resolution_and_xref", pipeline = false },
      { key = "canonical_dlt_pipeline", operation = local.canonical_pipeline ? "" : "canonical_survivorship", depends_on = "canonical_tombstone_sync", pipeline = local.canonical_pipeline },
    ],
    local.canonical_pipeline ? [
      { key = "canonical_survivorship_apply", operation = "canonical_survivorship", depends_on = "canonical_dlt_pipeline", pipeline = false },
    ] : [],
    [
      { key = "gold_reconciliation", operation = "canonical_gold_reconcile", depends_on = local.canonical_pipeline ? "canonical_survivorship_apply" : "canonical_dlt_pipeline", pipeline = false },
    ],
  )

  # Consumers read the redirect views, the TBM cost view (ADR 0023), the AI
  # governance view (ADR 0030), the asset life cycle view (ADR 0032), the placement
  # and rotation views (ADR 0033) and the data quality views over them, which hold
  # no payload; the exposure views, the facts and the vulnerability response rollup
  # (ADR 0032), and the cloud security findings views (ADR 0048), which say what
  # is open on which resource, and the three VMware views (ADR 0064), which hold
  # each machine's IP addresses, host name and vCenter, the software installed
  # on it and the machines and addresses it calls, and so say what may be
  # vulnerable where and how it is reached, have groups of their own.
  canonical_rotation_views = [
    "vw_fact_app_active_placement_current", "vw_fact_app_site_rotations_current",
    "vw_app_site_rotation_compliance",
  ]
  canonical_shared_views = concat([
    "vw_canonical_entity_current", "vw_fact_entity_relationships_current",
    "vw_fact_entity_finops_current", "vw_ai_governance_current",
    "vw_it_asset_lifecycle_current",
    "vw_data_quality_entity_scorecard", "vw_data_quality_quarantine_summary",
    "vw_data_quality_dimension_scores", "vw_data_quality_exceptions",
    # The names ServiceNow holds and the names given for them (ADR 0059): names
    # of vendors, products and applications, and no payload.
    "vw_name_normalisation", "vw_entrio_portfolio", "vw_name_corrections",
    "vw_vendor_concentration",
    "vw_messaging_current",
    "vw_design_consistency_current",
    "vw_design_comparison_current",
    # What applications exchange and how it is known, with no address, port or
    # process (ADR 0074).
    "vw_application_data_flows_current", "vw_application_flow_coverage_current",
    "vw_permitted_access_current",
    # What an application is built from, declared beside discovered, with
    # nothing of what is installed on which machine (ADR 0075).
    "vw_application_components_current", "vw_application_technologies_current",
    "vw_application_interfaces_current", "vw_application_repositories_current",
    "vw_application_build_coverage_current",
    # Where each application runs and whether the internet reaches it, and the
    # links between sources the run stated, with no address, host name,
    # account or identity (ADR 0076).
    "vw_application_hosting_exposure_current", "vw_hosting_links_current",
    # What the failure of a thing reaches and how sure that is, the recovery
    # objectives a design declares, the running resources no application is
    # named on, and of each area of a review whether the data answers it, with
    # no account, address or host name (ADR 0077).
    "vw_impact_current", "vw_application_impact_current",
    "vw_application_recovery_objectives_current",
    "vw_unattributed_resources_current", "vw_review_sources_current",
    "vw_application_review_coverage_current", "vw_cross_source_links_current",
    # Each policy violation and drift finding with the application it is tied
    # to by identifiers, and of each engine whether its results were read,
    # with no ID, no name and no text of the configuration of a running
    # resource (ADR 0079).
    "vw_architecture_findings_current", "vw_architecture_evaluations_current",
    # Each architecture decision with the application it is tied to by
    # identifiers: where it stands and where to open it, never what it says
    # (ADR 0084).
    "vw_application_decisions_current",
    # How each application scored, with no name of a resource (ADR 0090).
    "vw_application_scorecards_current",
  ], local.canonical_rotation_views)
  canonical_exposure_views = [
    "vw_fact_entity_exposures_current", "vw_vr_exposure_current",
    "vw_security_findings_current", "vw_security_finding_counts_current",
    "vw_cloud_network_current",
    "vw_vmware_machines_current",
    "vw_vmware_installed_software_current", "vw_vmware_dependencies_current",
    # Each flow and connection with the addresses, host names, ports and
    # processes an observed one was seen with (ADR 0074, ADR 0080).
    "vw_data_flows_current",
    # The software installed on the machines of each application (ADR 0075).
    "vw_application_installed_software_current",
    # Each resource an application runs on with its account, each resource
    # with the address, host names and rule that expose it, and the privilege
    # of the identities tied to an application (ADR 0076).
    "vw_hosting_current", "vw_internet_exposure_current",
    "vw_identity_privilege_current",
    # The ID its provider knows a running resource by, which holds its
    # account, its name and the values that differ from the design, for each
    # finding that names one (ADR 0079).
    "vw_architecture_finding_resources_current",
    # Each record by the ID its source gives it, which can hold an account or
    # a host name, with the entity it is (ADR 0086).
    "vw_entity_records_current",
    # Each scorecard rule an application fails and what the products it runs on
    # are set up to do, each with the names of running resources that lack a
    # protection (ADR 0090).
    "vw_application_scorecard_findings_current",
    "vw_application_product_capabilities_current",
  ]
  # Product owners' Genie space reads exposures, so its groups are exposure readers.
  canonical_exposure_groups = distinct(concat(var.canonical_exposure_reader_groups, var.genie_product_owner_groups))

  # What each persona's Genie space reads (ardoq_sync.canonical.genie_ontology), by
  # schema; Genie runs every question with the asking user's own grants.
  genie_spaces = {
    arb = {
      gold = [
        "vw_canonical_entity_current", "vw_fact_entity_relationships_current",
        "vw_application_data_flows_current", "vw_application_flow_coverage_current",
        "vw_permitted_access_current",
        "vw_application_components_current", "vw_application_technologies_current",
        "vw_application_interfaces_current", "vw_application_repositories_current",
        "vw_application_build_coverage_current",
        "vw_application_hosting_exposure_current", "vw_hosting_links_current",
        "vw_impact_current", "vw_application_recovery_objectives_current",
        "vw_application_review_coverage_current",
        "vw_data_quality_entity_scorecard",
        "vw_data_quality_quarantine_summary", "vw_data_quality_dimension_scores",
        "vw_data_quality_exceptions", "mv_pattern_and_resiliency_conformance",
        "mv_estate_and_provenance_health", "mv_data_quality_six_dimensions",
        "mv_finops_tbm_posture", "mv_ai_governance_posture",
        "mv_it_asset_lifecycle_posture",
        "vw_app_site_rotation_compliance", "vw_fact_app_site_rotations_current",
        "mv_app_site_rotation_posture",
      ]
      read = ["v_evidence_drift_findings", "v_evidence_policy_violations"]
    }
    product_owner = {
      gold = [
        "vw_canonical_entity_current", "vw_fact_entity_exposures_current",
        "vw_fact_entity_relationships_current", "vw_fact_entity_finops_current",
        "vw_data_quality_exceptions", "mv_enterprise_risk_posture",
        "mv_pattern_and_resiliency_conformance", "mv_finops_tbm_posture",
        "mv_ai_governance_posture", "mv_it_asset_lifecycle_posture",
        "mv_vr_exposure_posture",
        "vw_app_site_rotation_compliance", "vw_fact_app_site_rotations_current",
        "mv_app_site_rotation_posture",
      ]
      read = [
        "v_evidence_drift_findings", "v_evidence_policy_violations",
        "v_evidence_threat_exposures",
      ]
    }
    business_owner = {
      gold = [
        "vw_canonical_entity_current", "vw_data_quality_entity_scorecard",
        "vw_fact_entity_finops_current", "mv_enterprise_risk_posture",
        "mv_estate_and_provenance_health", "mv_data_quality_six_dimensions",
        "mv_finops_tbm_posture", "mv_ai_governance_posture",
        "mv_it_asset_lifecycle_posture",
        "vw_app_site_rotation_compliance", "mv_app_site_rotation_posture",
      ]
      read = ["v_evidence_policy_violations"]
    }
    c_suite = {
      gold = [
        "vw_canonical_entity_current", "vw_fact_entity_finops_current",
        "mv_enterprise_risk_posture", "mv_pattern_and_resiliency_conformance",
        "mv_estate_and_provenance_health", "mv_data_quality_six_dimensions",
        "mv_finops_tbm_posture", "mv_ai_governance_posture",
        "mv_it_asset_lifecycle_posture", "mv_vr_exposure_posture",
        "mv_app_site_rotation_posture",
      ]
      read = [
        "v_environments", "v_evidence_drift_findings", "v_evidence_policy_violations",
        "v_sync_run_results", "mv_platform_sync_slo",
      ]
    }
  }
  genie_groups = {
    arb            = var.genie_arb_groups
    product_owner  = var.genie_product_owner_groups
    business_owner = var.genie_business_owner_groups
    c_suite        = var.genie_c_suite_groups
  }
  # One grant per group and object, however many spaces name it.
  genie_grants = {
    for layer in ["gold", "read"] : layer => {
      for pair in distinct(flatten([
        for persona, groups in local.genie_groups : [
          for object in local.genie_spaces[persona][layer] : [
            for group in groups : { object = object, group = group }
          ]
        ]
      ])) : "${pair.object}|${pair.group}" => { view = pair.object, group = pair.group }
    }
  }
  genie_gold_groups = toset(distinct([for grant in values(local.genie_grants.gold) : grant.group]))
  genie_read_groups = toset(distinct([for grant in values(local.genie_grants.read) : grant.group]))

  canonical_view_grants = local.canonical_enabled ? merge(
    {
      for pair in setproduct(local.canonical_shared_views, var.canonical_consumer_groups) :
      "${pair[0]}|${pair[1]}" => { view = pair[0], group = pair[1] }
    },
    {
      for pair in setproduct(local.canonical_exposure_views, local.canonical_exposure_groups) :
      "${pair[0]}|${pair[1]}" => { view = pair[0], group = pair[1] }
    },
    local.genie_grants.gold,
  ) : {}
  canonical_reader_groups = local.canonical_enabled ? toset(concat(
    var.canonical_consumer_groups, local.canonical_exposure_groups, tolist(local.genie_gold_groups)
  )) : toset([])
  # In a masked deployment (ADR 0061) a steward group is granted the tables it
  # reviews, which hold the real values, only where it is the group that reads
  # unmasked; any other is granted nothing, and stewards the masked views.
  canonical_steward_group_names = [
    for group in var.canonical_steward_groups : group
    if var.read_model_masking_secret_scope == "" || group == var.read_model_unmasked_group
  ]
  canonical_steward_groups = local.canonical_enabled ? toset(local.canonical_steward_group_names) : toset([])
  # One USE_CATALOG grant per group, whether it reads Gold, stewards or reads the
  # read schema through a Genie space.
  canonical_catalog_groups = setunion(
    local.canonical_reader_groups, local.canonical_steward_groups, local.genie_read_groups
  )

  # The tables stewards review, each with its schema.
  # They write only the exclusions.
  canonical_steward_reads = {
    quarantine_items                         = local.canonical_schemas.silver_cleansed
    entity_match_candidates                  = local.canonical_schemas.silver_identity
    entity_merge_history                     = local.canonical_schemas.silver_canonical
    canonical_entity_survivorship_quarantine = local.canonical_schemas.silver_canonical
  }
  canonical_steward_read_grants = local.canonical_enabled ? {
    for pair in setproduct(keys(local.canonical_steward_reads), local.canonical_steward_group_names) :
    "${pair[0]}|${pair[1]}" => { table = "${local.canonical_steward_reads[pair[0]]}.${pair[0]}", group = pair[1] }
  } : {}
  canonical_steward_schema_grants = local.canonical_enabled ? {
    for pair in setproduct(distinct(values(local.canonical_steward_reads)), local.canonical_steward_group_names) :
    "${pair[0]}|${pair[1]}" => { schema = pair[0], group = pair[1] }
  } : {}
}

# The canonical job's own identity. It has no API Management
# access: Terraform hands each task its settings as environment variables named
# like the sync's named values (ardoq_sync.canonical.settings), and the task
# reads no feature flag. It owns the canonical layers; the sync identity only
# stages records under DBFS_BASE_PATH and reads the rotation compliance view.
locals {
  canonical_principal = one(databricks_service_principal.canonical[*].application_id)

  # <catalog>.<schema>.<volume> of the sync base, the staging folder and the wheel.
  canonical_stage_base   = var.canonical_stage_path != "" ? var.canonical_stage_path : var.dbfs_base_path
  canonical_sync_volume  = try(join(".", regex("^/Volumes/([^/]+)/([^/]+)/([^/]+)", var.dbfs_base_path)), "")
  canonical_stage_volume = try(join(".", regex("^/Volumes/([^/]+)/([^/]+)/([^/]+)", local.canonical_stage_base)), "")
  canonical_wheel_volume = join(".", regex("^/Volumes/([^/]+)/([^/]+)/([^/]+)/", var.wheel_path))
  # Task 1 reads and removes the staged files; every task, and the pipeline, installs the wheel.
  canonical_volume_privileges = local.canonical_enabled && local.canonical_stage_volume != "" ? {
    for volume, privileges in {
      for entry in [
        { volume = local.canonical_stage_volume, privileges = ["READ_VOLUME", "WRITE_VOLUME"] },
        { volume = local.canonical_wheel_volume, privileges = ["READ_VOLUME"] },
      ] : entry.volume => entry.privileges...
    } : volume => sort(distinct(flatten(privileges)))
  } : {}
  canonical_layer_schemas = [for name in values(local.canonical_schemas) : "${var.unity_catalog_catalog}.${name}"]
  # The volumes' schemas; a canonical layer already has USE_SCHEMA from its own grant.
  canonical_volume_schemas = toset([
    for volume in keys(local.canonical_volume_privileges) :
    join(".", slice(split(".", volume), 0, 2))
    if !contains(local.canonical_layer_schemas, join(".", slice(split(".", volume), 0, 2)))
  ])
  canonical_identity_catalogs = local.canonical_enabled ? toset(concat(
    [var.unity_catalog_catalog], [for volume in keys(local.canonical_volume_privileges) : split(".", volume)[0]]
  )) : toset([])

  canonical_spark_env = merge(
    {
      ARDOQ_SYNC_CANONICAL_SETTINGS     = "environment"
      AZURE_TENANT_ID                   = var.tenant_id
      AZURE_CLIENT_ID                   = var.canonical_service_principal_application_id
      AZURE_CLIENT_SECRET               = "{{secrets/${var.canonical_secret_scope}/${var.canonical_client_secret_key}}}"
      DATABRICKS_HOST                   = var.databricks_host
      DATABRICKS_SQL_WAREHOUSE_ID       = one(databricks_sql_endpoint.canonical[*].id)
      UNITY_CATALOG_CATALOG             = var.unity_catalog_catalog
      UNITY_CATALOG_SCHEMA              = var.unity_catalog_schema
      CANONICAL_SCHEMA_BRONZE           = local.canonical_schemas.bronze
      CANONICAL_SCHEMA_SILVER_CLEANSED  = local.canonical_schemas.silver_cleansed
      CANONICAL_SCHEMA_SILVER_IDENTITY  = local.canonical_schemas.silver_identity
      CANONICAL_SCHEMA_SILVER_CANONICAL = local.canonical_schemas.silver_canonical
      CANONICAL_SCHEMA_GOLD             = local.canonical_schemas.gold
      CANONICAL_EXECUTION               = "job"
      CANONICAL_STALE_DISCOVERY_DAYS    = tostring(var.canonical_stale_discovery_days)
      CANONICAL_ROTATION_RETENTION_DAYS = tostring(var.canonical_rotation_retention_days)
      CANONICAL_ROTATION_SLA_DAYS       = tostring(var.canonical_rotation_sla_days)
      CANONICAL_ROTATION_TIER1_SLA_DAYS = tostring(var.canonical_rotation_tier1_sla_days)
      CANONICAL_ROTATION_MIN_SOAK_HOURS = tostring(var.canonical_rotation_min_soak_hours)
      DBFS_BASE_PATH                    = local.canonical_stage_base
      # Where the deployment publishes (ADR 0072): the job repeats it in the
      # view of review coverage and does nothing else by it.
      PUBLISH_TARGET                 = var.publish_target
      CANONICAL_EVIDENCE_SIGNING_KEY = "{{secrets/${var.canonical_secret_scope}/${var.canonical_signing_key_key}}}"
    },
    local.canonical_pipeline ? { DATABRICKS_DLT_PIPELINE_ID = one(databricks_pipeline.canonical_dlt[*].id) } : {},
    var.canonical_survivorship_registry == "" ? {} : { CANONICAL_SURVIVORSHIP_REGISTRY = var.canonical_survivorship_registry },
    var.canonical_match_registry == "" ? {} : { CANONICAL_MATCH_REGISTRY = var.canonical_match_registry },
    var.read_model_masking_secret_scope == "" ? {} : {
      READ_MODEL_MASKING_SECRET_SCOPE = var.read_model_masking_secret_scope
      READ_MODEL_MASKING_SECRET_KEY   = var.read_model_masking_secret_key
      READ_MODEL_UNMASKED_GROUP       = var.read_model_unmasked_group
    },
    var.read_model_masking_removed ? { READ_MODEL_MASKING_REMOVED = "true" } : {},
    length(var.masking_public_domains) == 0 ? {} : {
      ARDOQ_MASKING_PUBLIC_DOMAINS = join(",", var.masking_public_domains)
    },
    (var.canonical_cribl_ingest_url == "" || var.canonical_cribl_token_key == "") ? {} : {
      CRIBL_INGEST_URL = var.canonical_cribl_ingest_url
      CRIBL_AUTH_TOKEN = "{{secrets/${var.canonical_secret_scope}/${var.canonical_cribl_token_key}}}"
    },
  )
}

resource "databricks_service_principal" "canonical" {
  count          = local.canonical_enabled ? 1 : 0
  application_id = var.canonical_service_principal_application_id
  display_name   = "${local.name}-canonical"

  # The job runs as this identity on a job cluster of its own and through its SQL
  # warehouse. Without these the run stops before its first task: "does not have
  # access to Databricks Workspace", then "not authorized to create clusters".
  workspace_access      = true
  allow_cluster_create  = true
  databricks_sql_access = true

  lifecycle {
    precondition {
      condition     = var.canonical_service_principal_application_id != "" && lower(var.canonical_service_principal_application_id) != lower(var.sync_service_principal_application_id)
      error_message = "enable_canonical_medallion_dag needs canonical_service_principal_application_id: a service principal of the canonical job's own, not the sync's."
    }
    precondition {
      condition     = var.canonical_secret_scope != "" && var.canonical_secret_scope != var.secret_scope
      error_message = "enable_canonical_medallion_dag needs canonical_secret_scope: a scope that holds only the canonical identity's secrets, not secret_scope, because READ on a scope reads every secret in it."
    }
    precondition {
      condition     = var.canonical_cribl_token_key == "" || var.canonical_cribl_ingest_url != ""
      error_message = "canonical_cribl_token_key needs canonical_cribl_ingest_url."
    }
    precondition {
      condition     = var.canonical_signing_key_key != "" && !contains([var.canonical_client_secret_key, var.canonical_cribl_token_key], var.canonical_signing_key_key)
      error_message = "enable_canonical_medallion_dag needs canonical_signing_key_key: the key in canonical_secret_scope of the job's own evidence signing key, not its client secret or Cribl token."
    }
  }
}

# Lets the job cluster resolve the identity's secrets, and nothing of the sync's.
resource "databricks_secret_acl" "canonical" {
  count      = local.canonical_enabled ? 1 : 0
  scope      = var.canonical_secret_scope
  principal  = local.canonical_principal
  permission = "READ"
}

# The masking key of a DEV or QA deployment (ADR 0061) is read, with secret(),
# by the two identities that write the masked rows of the published views, and
# by nobody else: a reader of a view is given no access to the scope, because
# whoever can read it can read the key. The bootstrap's --ensure-masking-key
# makes the scope and the key before this is applied.
resource "databricks_secret_acl" "masking_key_sync" {
  count      = var.read_model_masking_secret_scope == "" ? 0 : 1
  scope      = var.read_model_masking_secret_scope
  principal  = data.databricks_service_principal.sync.application_id
  permission = "READ"
}

resource "databricks_secret_acl" "masking_key_canonical" {
  count      = local.canonical_enabled && var.read_model_masking_secret_scope != "" ? 1 : 0
  scope      = var.read_model_masking_secret_scope
  principal  = local.canonical_principal
  permission = "READ"
}

# A warehouse of its own, as for the API: its permissions below are authoritative.
resource "databricks_sql_endpoint" "canonical" {
  count                     = local.canonical_enabled ? 1 : 0
  name                      = "${local.name}-canonical"
  cluster_size              = "2X-Small"
  max_num_clusters          = 1
  auto_stop_mins            = 10
  enable_serverless_compute = true
  warehouse_type            = "PRO"
}

resource "databricks_permissions" "canonical_warehouse" {
  count           = local.canonical_enabled ? 1 : 0
  sql_endpoint_id = databricks_sql_endpoint.canonical[0].id

  access_control {
    group_name       = var.job_admin_group
    permission_level = "CAN_MANAGE"
  }

  access_control {
    service_principal_name = local.canonical_principal
    permission_level       = "CAN_USE"
  }
}

resource "databricks_schema" "canonical" {
  for_each     = local.canonical_enabled ? local.canonical_schemas : {}
  catalog_name = var.unity_catalog_catalog
  name         = each.value
  comment      = "ardoq-sync canonical data model, ${each.key} layer (ADR 0015). Managed by Terraform."
}

resource "databricks_grant" "canonical_identity_catalogs" {
  for_each   = local.canonical_identity_catalogs
  catalog    = each.value
  principal  = local.canonical_principal
  privileges = ["USE_CATALOG"]
}

# The canonical identity runs every task and the pipeline. It creates and writes
# the tables of each layer; the pipeline publishes its materialized views to the
# canonical layer.
resource "databricks_grant" "canonical_identity_schemas" {
  for_each  = databricks_schema.canonical
  schema    = "${var.unity_catalog_catalog}.${each.value.name}"
  principal = local.canonical_principal
  privileges = concat(
    ["USE_SCHEMA", "CREATE_TABLE", "MODIFY", "SELECT"],
    each.key == "silver_canonical" ? ["CREATE_MATERIALIZED_VIEW"] : [],
    # A masked deployment writes the functions its masked rows are worked out
    # with beside the Gold views (ADR 0061).
    each.key == "gold" && var.read_model_masking_secret_scope != "" ? ["CREATE_FUNCTION"] : [],
  )
}

resource "databricks_grant" "canonical_identity_volume_schemas" {
  for_each   = local.canonical_volume_schemas
  schema     = each.value
  principal  = local.canonical_principal
  privileges = ["USE_SCHEMA"]
}

resource "databricks_grant" "canonical_identity_volumes" {
  for_each   = local.canonical_volume_privileges
  volume     = each.key
  principal  = local.canonical_principal
  privileges = each.value
}

# The pipeline's source: two lines, because its datasets are defined by the
# package (ardoq_sync.canonical.dlt_pipeline) from the configuration below.
resource "databricks_workspace_file" "canonical_pipeline" {
  count = local.canonical_pipeline ? 1 : 0
  path  = "/Shared/${local.name}/canonical_survivorship_pipeline.py"
  content_base64 = base64encode(<<-EOT
    # The ardoq-sync canonical survivorship pipeline (ADR 0015). Managed by Terraform.
    from ardoq_sync.canonical.dlt_pipeline import register

    register(spark)
  EOT
  )
}

resource "databricks_pipeline" "canonical_dlt" {
  count       = local.canonical_pipeline ? 1 : 0
  name        = "${local.name}-canonical-survivorship"
  catalog     = var.unity_catalog_catalog
  schema      = local.canonical_schemas.silver_canonical
  serverless  = true
  photon      = true
  continuous  = false
  development = false
  channel     = "CURRENT"

  library {
    file {
      path = databricks_workspace_file.canonical_pipeline[0].path
    }
  }

  environment {
    dependencies = [var.wheel_path]
  }

  # Read by settings_from_conf; they must match the job's environment above.
  configuration = merge(
    {
      "ardoq_sync.canonical.catalog"                 = var.unity_catalog_catalog
      "ardoq_sync.canonical.schema.bronze"           = local.canonical_schemas.bronze
      "ardoq_sync.canonical.schema.silver_cleansed"  = local.canonical_schemas.silver_cleansed
      "ardoq_sync.canonical.schema.silver_identity"  = local.canonical_schemas.silver_identity
      "ardoq_sync.canonical.schema.silver_canonical" = local.canonical_schemas.silver_canonical
      "ardoq_sync.canonical.schema.gold"             = local.canonical_schemas.gold
    },
    var.canonical_survivorship_registry == "" ? {} : {
      "ardoq_sync.canonical.survivorship_registry" = var.canonical_survivorship_registry
    },
  )

  run_as {
    service_principal_name = local.canonical_principal
  }

  depends_on = [
    databricks_grant.canonical_identity_catalogs,
    databricks_grant.canonical_identity_schemas,
    databricks_grant.canonical_identity_volumes,
  ]
}

resource "databricks_permissions" "canonical_pipeline" {
  count       = local.canonical_pipeline ? 1 : 0
  pipeline_id = databricks_pipeline.canonical_dlt[0].id

  access_control {
    group_name       = var.job_admin_group
    permission_level = "CAN_MANAGE"
  }

  # The job's pipeline_task starts updates as the job's run-as identity.
  access_control {
    service_principal_name = local.canonical_principal
    permission_level       = "CAN_RUN"
  }
}

resource "databricks_job" "canonical" {
  count       = local.canonical_enabled ? 1 : 0
  name        = "${local.name}-canonical"
  description = "Runs the ardoq-sync canonical data model (ADR 0015) as its own identity: Bronze and Silver cleanse, identity resolution, tombstones, survivorship and Gold, after the sync stages its records. Managed by Terraform."

  # One run at a time, and a trigger that fires during a run waits for it.
  max_concurrent_runs = 1
  timeout_seconds     = 14400

  queue {
    enabled = true
  }

  # The sync writes one file per source and run under canonical_stage/; the job
  # starts once they have stopped arriving, and Task 1 removes what it loads.
  trigger {
    pause_status = var.schedule_paused ? "PAUSED" : "UNPAUSED"

    file_arrival {
      url                               = "${local.canonical_stage_base}/${local.canonical_stage_dirname}/"
      min_time_between_triggers_seconds = 300
      wait_after_last_change_seconds    = 120
    }
  }

  run_as {
    service_principal_name = local.canonical_principal
  }

  job_cluster {
    job_cluster_key = "canonical"

    new_cluster {
      spark_version      = var.spark_version
      node_type_id       = var.node_type_id
      num_workers        = 0
      data_security_mode = "SINGLE_USER"
      single_user_name   = local.canonical_principal

      spark_conf = {
        "spark.databricks.cluster.profile" = "singleNode"
        "spark.master"                     = "local[*]"
      }
      custom_tags = {
        ResourceClass = "SingleNode"
      }

      spark_env_vars = local.canonical_spark_env
    }
  }

  # Keyed by task_key, so the tasks are declared in the provider's sorted order.
  dynamic "task" {
    for_each = { for task in local.canonical_tasks : task.key => task }

    content {
      task_key        = task.key
      job_cluster_key = task.value.pipeline ? null : "canonical"
      timeout_seconds = 7200
      # Every task is safe to run again, so a transient warehouse failure is retried
      # once before the job fails.
      max_retries = 1

      dynamic "depends_on" {
        for_each = task.value.depends_on == "" ? [] : [task.value.depends_on]
        content {
          task_key = depends_on.value
        }
      }

      dynamic "pipeline_task" {
        for_each = task.value.pipeline ? [one(databricks_pipeline.canonical_dlt[*].id)] : []
        content {
          pipeline_id  = pipeline_task.value
          full_refresh = false
        }
      }

      dynamic "python_wheel_task" {
        for_each = task.value.pipeline ? [] : [task.value.operation]
        content {
          package_name = "ardoq-sync"
          entry_point  = "ardoq-sync"
          parameters   = ["--operation", python_wheel_task.value]
        }
      }

      dynamic "library" {
        for_each = task.value.pipeline ? [] : [var.wheel_path]
        content {
          whl = library.value
        }
      }
    }
  }

  # The Gold views change here, so their copy in Lakebase is refreshed here too
  # (ADR 0057), whether or not the tasks before it succeeded: a run that failed
  # part way has still changed some of them.
  dynamic "task" {
    for_each = local.lakebase_enabled ? [one(databricks_job.lakebase_refresh[*].id)] : []
    content {
      task_key = "lakebase_refresh"
      run_if   = "ALL_DONE"

      depends_on {
        task_key = "gold_reconciliation"
      }

      run_job_task {
        job_id = task.value
      }
    }
  }

  email_notifications {
    on_failure = var.failure_notification_emails
  }

  tags = {
    application = "ardoq-sync"
    environment = var.environment
    component   = "canonical"
  }

  lifecycle {
    precondition {
      condition     = startswith(local.canonical_stage_base, "/Volumes/")
      error_message = "enable_canonical_medallion_dag needs canonical_stage_path or dbfs_base_path under /Volumes/ for the file-arrival trigger."
    }
    precondition {
      condition     = local.canonical_stage_volume != local.canonical_wheel_volume
      error_message = "The canonical staging volume must not be wheel_path's volume: WRITE_VOLUME on the staging volume would cover the wheel."
    }
    precondition {
      condition     = var.canonical_stage_path == "" || local.canonical_stage_volume != local.canonical_sync_volume
      error_message = "canonical_stage_path must use a Unity Catalog volume separate from dbfs_base_path."
    }
    # Config.load refuses the same, so the sync would stage for no layer.
    precondition {
      condition     = !contains(values(var.canonical_schemas), var.unity_catalog_schema)
      error_message = "No canonical_schemas entry may be unity_catalog_schema, the schema of the sync's own tables and views."
    }
  }

  depends_on = [
    databricks_grant.canonical_identity_catalogs,
    databricks_grant.canonical_identity_schemas,
    databricks_grant.canonical_identity_volume_schemas,
    databricks_grant.canonical_identity_volumes,
    databricks_permissions.canonical_warehouse,
    databricks_secret_acl.canonical,
  ]
}

resource "databricks_permissions" "canonical_job" {
  count  = local.canonical_enabled ? 1 : 0
  job_id = databricks_job.canonical[0].id

  access_control {
    group_name       = var.job_admin_group
    permission_level = "CAN_MANAGE"
  }
}

# Readers get the three redirect views and nothing under them: the Bronze,
# Silver and Gold base tables stay private to the canonical identity. Task 5
# creates the views, so on a first apply these grants fail until the canonical
# job has run once; apply again afterwards.
resource "databricks_grant" "canonical_reader_catalog" {
  for_each   = local.canonical_catalog_groups
  catalog    = var.unity_catalog_catalog
  principal  = each.value
  privileges = ["USE_CATALOG"]
}

resource "databricks_grant" "canonical_reader_gold_schema" {
  for_each   = local.canonical_reader_groups
  schema     = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}"
  principal  = each.value
  privileges = ["USE_SCHEMA"]
  depends_on = [databricks_schema.canonical]
}

resource "databricks_grant" "canonical_views" {
  for_each   = local.canonical_view_grants
  table      = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}.${each.value.view}"
  principal  = each.value.group
  privileges = ["SELECT"]
}

# The API lists the canonical model's data quality exceptions (ADR 0023). Task 5
# creates the view on its first run, so this grant fails until then; apply again.
resource "databricks_grant" "api_gold_schema" {
  count      = local.canonical_enabled ? 1 : 0
  schema     = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}"
  principal  = databricks_service_principal.api.application_id
  privileges = ["USE_SCHEMA"]
  depends_on = [databricks_schema.canonical]
}

resource "databricks_grant" "api_data_quality_exceptions" {
  count      = local.canonical_enabled ? 1 : 0
  table      = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}.vw_data_quality_exceptions"
  principal  = databricks_service_principal.api.application_id
  privileges = ["SELECT"]
}

# The API and its MCP tools list rotations and rotation compliance (ADR 0033) from
# the three placement and rotation views and their metric view. The canonical job
# creates them on its first run, so these grants fail until then; apply again.
resource "databricks_grant" "api_site_rotation_views" {
  for_each = local.canonical_enabled ? toset(concat(
    local.canonical_rotation_views, ["mv_app_site_rotation_posture"]
  )) : toset([])
  table      = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}.${each.value}"
  principal  = databricks_service_principal.api.application_id
  privileges = ["SELECT"]
  depends_on = [databricks_grant.api_gold_schema]
}

# The sync's rotation posture step stamps each application's rotation fields from
# the compliance view, and reads nothing else of the canonical model (ADR 0033).
# The sync identity already holds USE CATALOG to publish the read model. The
# canonical job creates the view on its first run, so this grant fails until then.
resource "databricks_grant" "sync_gold_schema" {
  count      = local.canonical_enabled ? 1 : 0
  schema     = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}"
  principal  = data.databricks_service_principal.sync.application_id
  privileges = ["USE_SCHEMA"]
  depends_on = [databricks_schema.canonical]
}

# What the canonical job of a masked deployment says of its masking, which the
# sync checks before every run (ADR 0061). The job creates the table on its
# first masked run, so this grant fails until then; apply again. A deployment
# that masks nothing has neither the table nor the grant.
resource "databricks_grant" "sync_masking_record" {
  count      = local.canonical_enabled && var.read_model_masking_secret_scope != "" ? 1 : 0
  table      = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}.masking_settings"
  principal  = data.databricks_service_principal.sync.application_id
  privileges = ["SELECT"]
  depends_on = [databricks_grant.sync_gold_schema]
}

# What the sync of a masked deployment says of its masking, which the canonical
# job checks before it refreshes a view (ADR 0061), and nothing else of the read
# model. The sync creates the table on its first masked run, so the table grant
# fails until then; apply again.
resource "databricks_grant" "canonical_read_schema" {
  count      = local.canonical_enabled && var.read_model_masking_secret_scope != "" ? 1 : 0
  schema     = "${var.unity_catalog_catalog}.${var.unity_catalog_schema}"
  principal  = local.canonical_principal
  privileges = ["USE_SCHEMA"]
}

resource "databricks_grant" "canonical_sync_masking_record" {
  count      = local.canonical_enabled && var.read_model_masking_secret_scope != "" ? 1 : 0
  table      = "${var.unity_catalog_catalog}.${var.unity_catalog_schema}.masking_settings"
  principal  = local.canonical_principal
  privileges = ["SELECT"]
  depends_on = [databricks_grant.canonical_read_schema]
}

resource "databricks_grant" "sync_rotation_compliance" {
  count      = local.canonical_enabled ? 1 : 0
  table      = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}.vw_app_site_rotation_compliance"
  principal  = data.databricks_service_principal.sync.application_id
  privileges = ["SELECT"]
  depends_on = [databricks_grant.sync_gold_schema]
}

# The sync reads the portfolio it hands to Entrio from Gold, and from nowhere
# else (ADR 0059). The canonical job creates the view on its first run, so this
# grant fails until then; apply again.
resource "databricks_grant" "sync_entrio_portfolio" {
  count      = local.canonical_enabled ? 1 : 0
  table      = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}.vw_entrio_portfolio"
  principal  = data.databricks_service_principal.sync.application_id
  privileges = ["SELECT"]
  depends_on = [databricks_grant.sync_gold_schema]
}

# The sync publishes one component for each enterprise entity from these two, with
# feature.merged_record.enabled on (ADR 0086). The canonical job creates them on
# its first run, so these grants fail until then; apply again.
resource "databricks_grant" "sync_merged_record" {
  for_each = local.canonical_enabled ? toset([
    "vw_canonical_entity_current",
    "vw_entity_records_current",
  ]) : toset([])
  table      = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}.${each.value}"
  principal  = data.databricks_service_principal.sync.application_id
  privileges = ["SELECT"]
  depends_on = [databricks_grant.sync_gold_schema]
}

# The Gold views the MCP tools read (ADR 0028), granted only while the endpoint is
# on. The canonical job creates them on its first run, so these grants fail until
# then; apply again.
resource "databricks_grant" "api_mcp_gold_views" {
  for_each = var.api_expose_mcp && local.canonical_enabled ? toset([
    "vw_canonical_entity_current",
    "vw_fact_entity_relationships_current",
    "vw_fact_entity_finops_current",
    "vw_fact_entity_exposures_current",
    "vw_data_quality_dimension_scores",
    "vw_data_quality_quarantine_summary",
  ]) : toset([])
  table      = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}.${each.value}"
  principal  = databricks_service_principal.api.application_id
  privileges = ["SELECT"]
  depends_on = [databricks_grant.api_gold_schema]
}

# The Gold views the API and its MCP tool read the review pack of an
# application from (ADR 0078), each section of a pack by one statement. Nine of
# them are views only the exposure readers are granted among people (flows
# with their addresses, installed software, hosting with its accounts,
# internet exposure, identity privilege, open security findings, the resources
# a finding names, the scorecard rules failed and the product capabilities):
# the API reads those only for a caller whose token carries intel.read, and
# withholds the section from any other. Four more views of a pack are granted above and
# are not named again, for one resource holds one principal's grant on one
# view: vw_data_quality_exceptions always, and vw_canonical_entity_current,
# vw_fact_entity_relationships_current (the risks a design ties to the
# application) and vw_fact_entity_exposures_current (its threat exposures,
# read only with intel.read) by api_mcp_gold_views while the MCP endpoint is
# on and here while it is off.
# The canonical job creates the views on its first run, so these grants fail
# until then; apply again.
resource "databricks_grant" "api_review_pack_views" {
  for_each = local.canonical_enabled ? toset(concat([
    "vw_application_review_coverage_current",
    "vw_review_sources_current",
    "vw_application_build_coverage_current",
    "vw_application_components_current",
    "vw_application_technologies_current",
    "vw_application_installed_software_current",
    "vw_application_interfaces_current",
    "vw_application_repositories_current",
    "vw_application_hosting_exposure_current",
    "vw_hosting_current",
    "vw_internet_exposure_current",
    "vw_identity_privilege_current",
    "vw_application_flow_coverage_current",
    "vw_application_data_flows_current",
    "vw_data_flows_current",
    "vw_application_impact_current",
    "vw_impact_current",
    "vw_application_recovery_objectives_current",
    "vw_design_comparison_current",
    "vw_design_consistency_current",
    "vw_architecture_evaluations_current",
    "vw_architecture_findings_current",
    "vw_architecture_finding_resources_current",
    "vw_application_decisions_current",
    "vw_application_scorecards_current",
    "vw_application_scorecard_findings_current",
    "vw_application_product_capabilities_current",
    "vw_security_findings_current",
    ], var.api_expose_mcp ? [] : [
    "vw_canonical_entity_current",
    "vw_fact_entity_relationships_current",
    "vw_fact_entity_exposures_current",
  ])) : toset([])
  table      = "${var.unity_catalog_catalog}.${local.canonical_schemas.gold}.${each.value}"
  principal  = databricks_service_principal.api.application_id
  privileges = ["SELECT"]
  depends_on = [databricks_grant.api_gold_schema]
}

# What the Genie spaces read in the read schema. The read model publisher creates
# these views on its first publish, and the metric view needs Databricks Runtime
# 17.3, so these grants fail until both hold; apply again afterwards.
resource "databricks_grant" "genie_read_schema" {
  for_each   = local.genie_read_groups
  schema     = "${var.unity_catalog_catalog}.${var.unity_catalog_schema}"
  principal  = each.value
  privileges = ["USE_SCHEMA"]
}

resource "databricks_grant" "genie_read_views" {
  for_each   = local.genie_grants.read
  table      = "${var.unity_catalog_catalog}.${var.unity_catalog_schema}.${each.value.view}"
  principal  = each.value.group
  privileges = ["SELECT"]
}

# Stewards review quarantined rows, match candidates and merges, and record or
# remove exclusions (Runbook 19); no other table is theirs. The tasks create
# these tables, so, like the view grants, the table grants fail on a first
# apply until the canonical job has run once.
resource "databricks_grant" "canonical_steward_schemas" {
  for_each   = local.canonical_steward_schema_grants
  schema     = "${var.unity_catalog_catalog}.${each.value.schema}"
  principal  = each.value.group
  privileges = ["USE_SCHEMA"]
  depends_on = [databricks_schema.canonical]
}

resource "databricks_grant" "canonical_steward_reads" {
  for_each   = local.canonical_steward_read_grants
  table      = "${var.unity_catalog_catalog}.${each.value.table}"
  principal  = each.value.group
  privileges = ["SELECT"]
}

resource "databricks_grant" "canonical_steward_exclusions" {
  for_each   = local.canonical_steward_groups
  table      = "${var.unity_catalog_catalog}.${local.canonical_schemas.silver_identity}.${local.canonical_exclusions_table}"
  principal  = each.value
  privileges = ["MODIFY", "SELECT"]
}
