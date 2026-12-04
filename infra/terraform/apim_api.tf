# The API in API Management: Entra ID tokens and a per-caller rate
# limit at the gateway, repeated by the service. Only GET and POST under /api/
# and the two probes reach the backend, which serves nothing else.
#
# The probes are operations of their own, and the catch-all stops at /api/, so
# no request matches both: the policy can tell a probe by its operation ID
# instead of by a path a caller chooses.

resource "azurerm_api_management_api" "ardoq_sync" {
  name                  = local.name
  resource_group_name   = var.apim_resource_group_name
  api_management_name   = var.apim_name
  revision              = "1"
  display_name          = "ardoq-sync (${var.environment})"
  path                  = var.environment == "prod" ? "ardoq-sync" : "ardoq-sync-${var.environment}"
  protocols             = ["https"]
  service_url           = "https://${var.api_hostname}"
  subscription_required = false
}

resource "azurerm_api_management_api_operation" "methods" {
  for_each            = toset(["GET", "POST"])
  operation_id        = lower(each.value)
  api_name            = azurerm_api_management_api.ardoq_sync.name
  api_management_name = var.apim_name
  resource_group_name = var.apim_resource_group_name
  display_name        = "${each.value} /api/*"
  method              = each.value
  url_template        = "/api/*"
}

resource "azurerm_api_management_api_operation" "probes" {
  for_each            = toset(["healthz", "readyz"])
  operation_id        = each.value
  api_name            = azurerm_api_management_api.ardoq_sync.name
  api_management_name = var.apim_name
  resource_group_name = var.apim_resource_group_name
  display_name        = "GET /${each.value}"
  method              = "GET"
  url_template        = "/${each.value}"
}

resource "azurerm_api_management_api_policy" "ardoq_sync" {
  api_name            = azurerm_api_management_api.ardoq_sync.name
  api_management_name = var.apim_name
  resource_group_name = var.apim_resource_group_name

  xml_content = <<-XML
    <policies>
      <inbound>
        <base />
        <choose>
          <when condition="@(context.Operation.Id == &quot;healthz&quot; || context.Operation.Id == &quot;readyz&quot;)">
            <rate-limit-by-key calls="${var.apim_rate_limit_per_minute}" renewal-period="60"
              counter-key="@(&quot;${local.name}-probe-&quot; + context.Request.IpAddress)" />
          </when>
          <otherwise>
            <validate-azure-ad-token tenant-id="${var.tenant_id}" output-token-variable-name="jwt">
              <audiences>
                <audience>${var.api_jwt_audience}</audience>
              </audiences>
            </validate-azure-ad-token>
            <rate-limit-by-key calls="${var.apim_rate_limit_per_minute}" renewal-period="60"
              counter-key="@(&quot;${local.name}-&quot; + (context.Variables.GetValueOrDefault&lt;Jwt&gt;(&quot;jwt&quot;)?.Subject ?? context.Request.IpAddress))" />
          </otherwise>
        </choose>
      </inbound>
      <backend>
        <base />
      </backend>
      <outbound>
        <base />
      </outbound>
      <on-error>
        <base />
      </on-error>
    </policies>
  XML
}
