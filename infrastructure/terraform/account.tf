# =============================================================================
# Account app
# account.ahara.io (static site) signs in through managed login and calls the
# account API at api.account.ahara.io. The API also hosts the key token
# endpoint and its JWKS, which take no Cognito token.
# =============================================================================

locals {
  account_hostname = "account.ahara.io"
  account_api_host = "api.account.ahara.io"
  key_issuer       = "https://${local.account_api_host}"

  account_api_env = {
    ACCESS_TABLE        = local.access_table_name
    KEYS_TABLE          = aws_dynamodb_table.api_keys.name
    REGISTRY_PARAM      = aws_ssm_parameter.app_registry.name
    OWNER_SUBJECT_PARAM = "/ahara/cognito/owner-subject"
    USER_POOL_ID        = module.ctx.cognito.user_pool_id
    SIGNING_KEY_ARN     = aws_kms_key.key_signing.arn
    SIGNING_KID         = aws_kms_key.key_signing.key_id
    ISSUER              = local.key_issuer
    COGNITO_DOMAIN      = "https://${module.ctx.cognito.domain}"
    COGNITO_ISSUER      = module.ctx.cognito.issuer
    ALLOWED_ORIGIN      = "https://${local.account_hostname}"
  }
}

resource "aws_cognito_user_pool_client" "account" {
  name         = "${local.prefix}-account"
  user_pool_id = module.ctx.cognito.user_pool_id

  generate_secret                      = false
  explicit_auth_flows                  = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_AUTH"]
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_flows_user_pool_client = true
  # aws.cognito.signin.user.admin lets the app set up the account's TOTP.
  allowed_oauth_scopes          = ["openid", "email", "profile", "aws.cognito.signin.user.admin"]
  callback_urls                 = ["https://${local.account_hostname}/callback"]
  logout_urls                   = ["https://${local.account_hostname}/"]
  supported_identity_providers  = local.federated_identity_providers
  prevent_user_existence_errors = "ENABLED"
}

# Cross-repo contract read by ahara-infra to build the trigger's client map.
resource "aws_ssm_parameter" "account_client" {
  name  = "/ahara/auth-trigger/clients/account"
  type  = "String"
  value = aws_cognito_user_pool_client.account.id
}

resource "aws_cognito_managed_login_branding" "account" {
  user_pool_id                = module.ctx.cognito.user_pool_id
  client_id                   = aws_cognito_user_pool_client.account.id
  use_cognito_provided_values = true
}

data "aws_iam_policy_document" "account_api" {
  statement {
    actions = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query"]
    resources = [
      aws_dynamodb_table.api_keys.arn,
      "${aws_dynamodb_table.api_keys.arn}/index/*",
    ]
  }
  statement {
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:Scan"]
    resources = [data.aws_dynamodb_table.access.arn]
  }
  statement {
    actions = ["ssm:GetParameter"]
    resources = [
      aws_ssm_parameter.app_registry.arn,
      "arn:aws:ssm:${local.aws_region}:${data.aws_caller_identity.current.account_id}:parameter/ahara/cognito/owner-subject",
    ]
  }
  statement {
    actions = [
      "cognito-idp:ListUsers",
      "cognito-idp:AdminGetUser",
      "cognito-idp:AdminCreateUser",
      "cognito-idp:AdminSetUserPassword",
      "cognito-idp:AdminEnableUser",
      "cognito-idp:AdminDisableUser",
    ]
    resources = [module.ctx.cognito.user_pool_arn]
  }
  statement {
    actions   = ["kms:Sign", "kms:GetPublicKey"]
    resources = [aws_kms_key.key_signing.arn]
  }
}

module "account_api" {
  source   = "git::https://github.com/chris-arsenault/ahara-tf-patterns.git//modules/alb-api"
  prefix   = local.prefix
  hostname = local.account_api_host

  vpc     = module.ctx.vpc
  alb     = module.ctx.alb
  cognito = module.ctx.cognito

  # Only the account app's access tokens reach the authenticated routes.
  jwt_claims = [
    { name = "client_id", values = [aws_cognito_user_pool_client.account.id] },
    { name = "token_use", values = ["access"] },
  ]

  environment = local.account_api_env
  iam_policy  = [data.aws_iam_policy_document.account_api.json]

  lambdas = {
    api = {
      binary = "${path.module}/../../backend/target/lambda/account-api/bootstrap"
      # Caps the token endpoint's request rate along with everything else.
      reserved_concurrent_executions = 10
      routes = [
        { priority = 360, paths = ["/health", "/.well-known/*", "/oauth/*"], methods = ["GET"], authenticated = false },
        { priority = 361, paths = ["/token", "/oauth/*"], methods = ["POST"], authenticated = false },
        { priority = 362, paths = ["/*"], authenticated = true },
      ]
    }
  }
}

# Published for product Terraform: the key issuer rule on each product route.
resource "aws_ssm_parameter" "key_issuer" {
  name  = "/${local.prefix}/key-issuer"
  type  = "String"
  value = local.key_issuer
}

resource "aws_ssm_parameter" "key_jwks" {
  name  = "/${local.prefix}/key-jwks"
  type  = "String"
  value = "${local.key_issuer}/.well-known/jwks.json"
}

# Published for MCP protected resource metadata: serves Cognito's endpoints
# with public-client ("none") CIMD support advertised.
resource "aws_ssm_parameter" "agent_issuer" {
  name  = "/${local.prefix}/agent-issuer"
  type  = "String"
  value = local.key_issuer
}
