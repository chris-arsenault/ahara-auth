# =============================================================================
# Account app at account.ahara.io
# Static SPA. Sign-in uses managed login with the account client (account.tf);
# MFA enrollment calls the Cognito user API directly with the access token.
# =============================================================================

module "account_site" {
  source         = "git::https://github.com/chris-arsenault/ahara-tf-patterns.git//modules/website"
  prefix         = local.prefix
  hostname       = local.account_hostname
  site_directory = "${path.module}/../../frontend/dist"

  runtime_config = {
    apiBaseUrl      = "https://${local.account_api_host}"
    cognitoDomain   = "https://${module.ctx.cognito.domain}"
    cognitoClientId = aws_cognito_user_pool_client.account.id
    cognitoRegion   = local.aws_region
    appBaseUrl      = "https://${local.account_hostname}"
  }
}
