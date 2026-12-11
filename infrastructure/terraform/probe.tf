# =============================================================================
# Key probe
# A test product wired only through the shared modules a product uses:
# alb-api with app claims and key rules, and the edge module with the key
# swapper. GET /probe echoes the token the ALB accepted. Chat-agent tokens
# bound to the probe resource (CIMD) and Ahara API keys for the probe app reach
# it; anything else gets 401 with a WWW-Authenticate challenge pointing at
# /.well-known/oauth-protected-resource.
# =============================================================================

locals {
  probe_hostname = "probe.account.ahara.io"
  probe_resource = "https://${local.probe_hostname}"
}

module "probe_api" {
  source   = "git::https://github.com/chris-arsenault/ahara-tf-patterns.git//modules/alb-api"
  prefix   = "${local.prefix}-probe"
  hostname = local.probe_hostname

  vpc     = module.ctx.vpc
  alb     = module.ctx.alb
  cognito = module.ctx.cognito

  # Pool tokens reach the probe only through a resource binding (chat agents
  # by CIMD), so the rule checks the product audience and the app claim.
  jwt_claims = [
    { name = "aud", values = [local.probe_resource] },
    { name = "ahara_apps", format = "string-array", values = ["probe"] },
    { name = "token_use", values = ["access"] },
  ]
  protected_resource = { priority = 365 }
  key_auth = {
    issuer   = local.key_issuer
    jwks     = "${local.key_issuer}/.well-known/jwks.json"
    audience = local.probe_resource
  }
  dns_record = false

  # The probe shares the account API binary; it reads only request headers.
  environment = local.account_api_env

  lambdas = {
    api = {
      binary                         = "${path.module}/../../backend/target/lambda/account-api/bootstrap"
      reserved_concurrent_executions = 2
      routes = [
        { priority = 364, paths = ["/probe"], methods = ["GET"], key_priority = 363 },
      ]
    }
  }
}

module "probe_edge" {
  source = "git::https://github.com/chris-arsenault/ahara-tf-patterns.git//modules/edge"

  hostname        = local.probe_hostname
  certificate_arn = module.probe_api.certificate_arn
  alb             = module.ctx.alb
  swapper         = { qualified_arn = aws_lambda_function.edge_swapper.qualified_arn }
}
