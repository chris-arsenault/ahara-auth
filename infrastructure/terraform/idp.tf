# =============================================================================
# Federated identity providers (Google, GitHub)
#
# Both OAuth apps use the shared Cognito callback URL:
#   https://auth.services.ahara.io/oauth2/idpresponse
#
# Google uses Cognito's native Google provider. GitHub does not implement OIDC
# natively, so Cognito talks to the stateless OIDC shim on api.account.ahara.io
# (/oauth/github/*). First-time sign-ins with a verified email matching an
# existing native Ahara account are linked automatically in pool-trigger.
# =============================================================================

data "aws_ssm_parameter" "google_client_id" {
  name = "/${local.prefix}/idp/google/client-id"
}

data "aws_ssm_parameter" "google_client_secret" {
  name = "/${local.prefix}/idp/google/client-secret"
}

data "aws_ssm_parameter" "github_client_id" {
  name = "/${local.prefix}/idp/github/client-id"
}

data "aws_ssm_parameter" "github_client_secret" {
  name = "/${local.prefix}/idp/github/client-secret"
}

resource "aws_cognito_identity_provider" "google" {
  user_pool_id  = module.ctx.cognito.user_pool_id
  provider_name = "Google"
  provider_type = "Google"

  provider_details = {
    authorize_scopes = "openid email profile"
    client_id        = nonsensitive(data.aws_ssm_parameter.google_client_id.value)
    client_secret    = data.aws_ssm_parameter.google_client_secret.value
  }

  attribute_mapping = {
    email          = "email"
    email_verified = "email_verified"
    name           = "name"
    picture        = "picture"
    username       = "sub"
  }

  lifecycle {
    ignore_changes = [
      provider_details["attributes_url"],
      provider_details["attributes_url_add_attributes"],
      provider_details["authorize_url"],
      provider_details["oidc_issuer"],
      provider_details["token_request_method"],
      provider_details["token_url"],
    ]
  }
}

resource "aws_cognito_identity_provider" "github" {
  user_pool_id  = module.ctx.cognito.user_pool_id
  provider_name = "GitHub"
  provider_type = "OIDC"

  provider_details = {
    client_id                 = nonsensitive(data.aws_ssm_parameter.github_client_id.value)
    client_secret             = data.aws_ssm_parameter.github_client_secret.value
    oidc_issuer               = "${local.key_issuer}/oauth/github"
    authorize_scopes          = "openid read:user user:email"
    attributes_request_method = "GET"
  }

  attribute_mapping = {
    email              = "email"
    email_verified     = "email_verified"
    name               = "name"
    preferred_username = "preferred_username"
    picture            = "picture"
    username           = "sub"
  }

  lifecycle {
    ignore_changes = [
      provider_details["attributes_url"],
      provider_details["attributes_url_add_attributes"],
      provider_details["authorize_url"],
      provider_details["jwks_uri"],
      provider_details["token_url"],
    ]
  }
}

locals {
  federated_identity_providers = [
    "COGNITO",
    aws_cognito_identity_provider.google.provider_name,
    aws_cognito_identity_provider.github.provider_name,
  ]
}
