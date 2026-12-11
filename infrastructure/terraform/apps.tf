# =============================================================================
# App registry
# Access policy per app key. App keys come from the client map: products
# publish their client IDs to /ahara/auth-trigger/clients/<app-key>.
#
#   open        anyone with an account
#   self-serve  accounts that add the app to themselves in the account app
#   granted     accounts the operator grants
#   hidden      granted, and not listed to anyone else
#
# internal = true makes MFA mandatory for every account granted the app, on
# every app. Apps without an entry use the default, which is the rule from
# before policies existed: grant required, MFA required.
# =============================================================================

locals {
  app_registry = {
    default = { policy = "granted", internal = true }
    apps = {
      account = { policy = "open", internal = false, enrollment = true, name = "Account" }
      # Test product for API keys (probe.tf). It has no Cognito client, so
      # open here grants no pool token to anyone.
      probe = { policy = "open", internal = false, name = "Key probe", resource = local.probe_resource }
    }
  }
}

resource "aws_ssm_parameter" "app_registry" {
  name  = "/${local.prefix}/app-registry"
  type  = "String"
  value = jsonencode(local.app_registry)
}
