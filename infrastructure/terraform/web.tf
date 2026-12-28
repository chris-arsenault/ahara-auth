# =============================================================================
# Shared public PKCE web client
#
# AWS Cognito fixes Managed Login Branding styles at 20 per user pool (non-
# adjustable, 1:1 per app client), while allowing up to 100 callback and 100
# logout URLs on a single app client. Every public Ahara web SPA shares this
# single PKCE client (consuming 1 branding slot total); per-app access is
# enforced by each product's ALB JWT rule on the `ahara_apps` claim.
# =============================================================================

locals {
  web_callback_urls = [
    "https://airwave.ahara.io/",
    "https://arconis.ahara.io/",
    "http://localhost:8976/callback",
    "https://canon.tsonu.com/auth/callback",
    "https://dosekit.ahara.io/",
    "https://linkdrop.ahara.io/",
    "https://mail.ahara.io/",
    "https://maps.ahara.io/",
    "https://music.ahara.io/",
    "https://music.tsonu.com/",
    "https://pathiel.ahara.io/",
    "https://presswright.ahara.io/",
    "https://rolling-local.ahara.io/admin",
    "https://rolling-local.ahara.io/register",
    "rollinglocal://oauth",
    "https://score-shelf.ahara.io/",
    "https://sulion.local.ahara.io/",
    "https://sulion.services.ahara.io/",
    "https://svap.ahara.io/",
    "https://tastebase.ahara.io/",
    "https://the-canonry.com/",
    "https://www.the-canonry.com/",
    "http://localhost:5000/",
    "https://tsonu.com/",
    "https://www.tsonu.com/",
    "https://voltaflora.ahara.io/",
    "https://yarnomancy.ahara.io/",
    "io.ahara.airwave:/oauth2redirect",
    "io.ahara.biopticon.probe:/oauth2redirect",
  ]

  web_logout_urls = [
    "https://airwave.ahara.io/",
    "https://arconis.ahara.io/",
    "https://canon.tsonu.com/",
    "https://dosekit.ahara.io/",
    "https://linkdrop.ahara.io/",
    "https://mail.ahara.io/",
    "https://maps.ahara.io/",
    "https://music.ahara.io/",
    "https://music.tsonu.com/",
    "https://pathiel.ahara.io/",
    "https://presswright.ahara.io/",
    "https://rolling-local.ahara.io/admin",
    "https://rolling-local.ahara.io/register",
    "https://score-shelf.ahara.io/",
    "https://sulion.local.ahara.io/",
    "https://sulion.services.ahara.io/",
    "https://svap.ahara.io/",
    "https://tastebase.ahara.io/",
    "https://the-canonry.com/",
    "https://www.the-canonry.com/",
    "http://localhost:5000/",
    "https://tsonu.com/",
    "https://www.tsonu.com/",
    "https://voltaflora.ahara.io/",
    "https://yarnomancy.ahara.io/",
    "io.ahara.airwave:/logout",
    "io.ahara.biopticon.probe:/logout",
  ]
}

resource "aws_cognito_user_pool_client" "web" {
  name         = "${local.prefix}-web"
  user_pool_id = module.ctx.cognito.user_pool_id

  generate_secret                      = false
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_scopes                 = ["openid", "email", "profile"]
  supported_identity_providers         = local.federated_identity_providers
  explicit_auth_flows                  = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH", "ALLOW_USER_AUTH"]
  callback_urls                        = local.web_callback_urls
  logout_urls                          = local.web_logout_urls
  prevent_user_existence_errors        = "ENABLED"
}

# Published for product Terraform: read by SPAs and their ALB jwt_claims rules.
resource "aws_ssm_parameter" "web_client_id" {
  name  = "/${local.prefix}/web-client-id"
  type  = "String"
  value = aws_cognito_user_pool_client.web.id
}

resource "aws_cognito_managed_login_branding" "web" {
  user_pool_id                = module.ctx.cognito.user_pool_id
  client_id                   = aws_cognito_user_pool_client.web.id
  use_cognito_provided_values = true
}
