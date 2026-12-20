# =============================================================================
# Pool trigger
# Cognito pre-signup, pre-authentication and pre-token-generation trigger.
# Gates every token issue on per-user app access. The pool's
# lambda_config in ahara-infra points here.
# =============================================================================

module "ctx" {
  source = "git::https://github.com/chris-arsenault/ahara-tf-patterns.git//modules/platform-context"
}

locals {
  # Owned by ahara-infra (services/identity.tf and services/auth-trigger.tf)
  # until the grants admin moves here.
  access_table_name = "ahara-business-app-authorizations"
  client_map_param  = "/ahara/auth-trigger/client-map"
}

data "aws_dynamodb_table" "access" {
  name = local.access_table_name
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
  }
}

data "aws_iam_policy_document" "pool_trigger" {
  statement {
    actions   = ["dynamodb:GetItem"]
    resources = [data.aws_dynamodb_table.access.arn]
  }
  statement {
    actions = ["ssm:GetParameter"]
    resources = [
      "arn:aws:ssm:${local.aws_region}:${data.aws_caller_identity.current.account_id}:parameter${local.client_map_param}",
      "arn:aws:ssm:${local.aws_region}:${data.aws_caller_identity.current.account_id}:parameter/ahara/cognito/owner-subject",
      aws_ssm_parameter.app_registry.arn,
    ]
  }
  statement {
    actions = [
      "cognito-idp:AdminGetUser",
      "cognito-idp:ListUsers",
      "cognito-idp:AdminLinkProviderForUser",
    ]
    resources = [module.ctx.cognito.user_pool_arn]
  }
}

resource "aws_iam_role" "pool_trigger" {
  name               = "${local.prefix}-pool-trigger"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy_attachment" "pool_trigger_basic" {
  role       = aws_iam_role.pool_trigger.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy_attachment" "pool_trigger_vpc" {
  role       = aws_iam_role.pool_trigger.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

resource "aws_iam_role_policy" "pool_trigger" {
  name   = "${local.prefix}-pool-trigger"
  role   = aws_iam_role.pool_trigger.id
  policy = data.aws_iam_policy_document.pool_trigger.json
}

module "pool_trigger" {
  source   = "git::https://github.com/chris-arsenault/ahara-tf-patterns.git//modules/lambda"
  name     = "${local.prefix}-pool-trigger"
  binary   = "${path.module}/../../backend/target/lambda/pool-trigger/bootstrap"
  role_arn = aws_iam_role.pool_trigger.arn
  timeout  = 5

  environment = {
    TABLE_NAME          = local.access_table_name
    CLIENT_MAP_PARAM    = local.client_map_param
    REGISTRY_PARAM      = aws_ssm_parameter.app_registry.name
    OWNER_SUBJECT_PARAM = "/ahara/cognito/owner-subject"
    WEB_CLIENT_ID       = aws_cognito_user_pool_client.web.id
    # legacy: the ported ahara-infra rule. policies: app policies and
    # per-account MFA.
    ACCESS_MODE = "policies"
  }

  vpc = module.ctx.vpc
}

resource "aws_lambda_permission" "pool_trigger_cognito" {
  statement_id  = "AllowCognitoInvoke"
  action        = "lambda:InvokeFunction"
  function_name = module.pool_trigger.function_name
  principal     = "cognito-idp.amazonaws.com"
  source_arn    = module.ctx.cognito.user_pool_arn
}

# Cross-repo contract: ahara-infra points the pool's lambda_config at this ARN.
resource "aws_ssm_parameter" "pool_trigger_arn" {
  name  = "/${local.prefix}/pool-trigger/arn"
  type  = "String"
  value = module.pool_trigger.function_arn
}
