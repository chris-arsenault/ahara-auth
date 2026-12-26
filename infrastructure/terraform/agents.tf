# =============================================================================
# Chat-agent sign-in (CIMD) on the shared pool
#
# Chat agents (claude.ai, ChatGPT) sign in to an Ahara MCP server with a
# client ID metadata document: the client ID is the agent's metadata URL,
# which Cognito fetches and accepts when it matches the CIMD policy below.
# Evidence from the M1 spike (scratch pool, 2026-12-11):
#   - the trigger and the token see the metadata URL as client_id, so it names
#     the agent, not the Ahara product;
#   - the product is bound into the access token's aud from the RFC 8707
#     resource parameter, only when that URL is a resource server in the pool
#     (an unregistered resource gives invalid_grant);
#   - the redirect URIs come from the metadata document, so the app client's
#     callback URL is never used;
#   - CIMD works only on managed login (domain managed_login_version = 2).
# One policy on one app client serves every product; the resource servers
# below are the list of products an agent can get a token for. Each product's
# ALB rule checks aud and the ahara_apps claim the pool trigger sets.
# =============================================================================

locals {
  # Metadata URL patterns of the chat agents allowed to sign in. Cognito
  # fetches a document only from a matching URL.
  agent_metadata_url_patterns = [
    "https://claude.ai/*",
    "https://chatgpt.com/*",
    "https://antigravity.google/oauth/client-metadata.json",
    "https://${local.account_api_host}/oauth/clients/chatgpt/*",
  ]

  # Keep each product's base resource for API keys and web/CLI audiences, and
  # register the full MCP endpoint URLs that clients send as RFC 8707 resource
  # indicators.
  product_resources = merge(
    {
      for key, app in local.app_registry.apps : key => app.resource
      if try(app.resource, null) != null
    },
    {
      arconis-mcp           = "${local.app_registry.apps.arconis.resource}/mcp"
      arconis-delivery-mcp  = "${local.app_registry.apps.arconis.resource}/delivery/mcp"
      tastebase-mcp         = "${local.app_registry.apps.tastebase.resource}/mcp"
      yarnomancy-mcp        = "${local.app_registry.apps.yarnomancy.resource}/mcp"
      presswright-mcp       = "${local.app_registry.apps.presswright.resource}/mcp"
      pathiel-mcp           = "${local.app_registry.apps.pathiel.resource}/mcp"
      voltaflora-mcp        = "${local.app_registry.apps.voltaflora.resource}/mcp"
      vellum-and-vector-mcp = "${local.app_registry.apps["vellum-and-vector"].resource}/mcp"
    }
  )
}

resource "aws_cognito_user_pool_client" "agents" {
  name         = "${local.prefix}-agents"
  user_pool_id = module.ctx.cognito.user_pool_id

  generate_secret                      = false
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "email", "profile"]
  supported_identity_providers         = local.federated_identity_providers
  explicit_auth_flows                  = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_AUTH"]
  # Required with the code flow; CIMD clients redirect to the URIs in their
  # own metadata document instead.
  callback_urls = ["https://${local.account_hostname}/agents"]

  prevent_user_existence_errors = "ENABLED"
}

resource "awscc_cognito_cimd_policy" "agents" {
  user_pool_id = module.ctx.cognito.user_pool_id
  client_id    = aws_cognito_user_pool_client.agents.id
  policy_name  = "${local.prefix}-agents"
  url_patterns = local.agent_metadata_url_patterns
  # Minimum allowed. A changed agent document is picked up after this, or at
  # once with UpdateClientMetadataURLState REFRESH.
  cache_duration = 86400
}

resource "aws_cognito_managed_login_branding" "agents" {
  user_pool_id                = module.ctx.cognito.user_pool_id
  client_id                   = aws_cognito_user_pool_client.agents.id
  use_cognito_provided_values = true
}

resource "aws_cognito_resource_server" "product" {
  for_each     = local.product_resources
  user_pool_id = module.ctx.cognito.user_pool_id
  identifier   = each.value
  name         = each.key

  scope {
    scope_name        = "access"
    scope_description = "Use ${each.key}"
  }
}
