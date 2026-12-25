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
      # MCP servers chat agents connect to. Base API resources cover API keys
      # and non-MCP clients; agents.tf also registers each full /mcp URL.
      yarnomancy          = { policy = "granted", internal = true, name = "Yarnomancy", resource = "https://api.yarnomancy.ahara.io" }
      presswright         = { policy = "granted", internal = true, name = "Presswright", resource = "https://api.presswright.ahara.io" }
      tastebase           = { policy = "granted", internal = true, name = "Tastebase", resource = "https://api.tastebase.ahara.io" }
      pathiel             = { policy = "open", internal = false, name = "Pathiel", resource = "https://api.pathiel.ahara.io" }
      voltaflora          = { policy = "open", internal = false, name = "Voltaflora", resource = "https://api.voltaflora.ahara.io" }
      "vellum-and-vector" = { policy = "open", internal = false, name = "Vellum & Vector", resource = "https://api.maps.ahara.io" }
      # The relay host carries WebSockets and stays off CloudFront; API keys
      # reach Arconis MCP through mcp.arconis.ahara.io, which the edge fronts.
      arconis = { policy = "open", internal = false, name = "Arconis", resource = "https://relay.arconis.ahara.io", key_resources = ["https://mcp.arconis.ahara.io"] }
      # Truck operators sign up themselves; the owner's admin routes check the subject.
      "rolling-local" = { policy = "open", internal = false, name = "Rolling Local", resource = "https://api.rolling-local.ahara.io" }
      # Same policy as the default; the resource is the REST API that API keys reach.
      "linkdrop-app" = { policy = "granted", internal = true, name = "Linkdrop", resource = "https://api.linkdrop.ahara.io" }
      # Same policy as the default; the resource is the plan MCP address the backend requires as aud.
      sulion = { policy = "granted", internal = true, name = "Sulion", resource = "https://sulion.services.ahara.io/mcp" }
      # Internal apps sharing ahara-auth-web; registered so the owner's break-glass
      # token and per-user grants populate their ahara_apps claim.
      "ahara-business-app"     = { policy = "granted", internal = true, name = "Ahara Mail" }
      airwave                  = { policy = "granted", internal = true, name = "Airwave" }
      "score-shelf-app"        = { policy = "granted", internal = true, name = "Score Shelf" }
      dosekit                  = { policy = "granted", internal = true, name = "DoseKit" }
      svap                     = { policy = "granted", internal = true, name = "SVAP" }
      "tsonu-canon"            = { policy = "granted", internal = true, name = "Tsonu Canon" }
      "tsonu-music"            = { policy = "granted", internal = true, name = "Tsonu Music" }
      canonry                  = { policy = "granted", internal = true, name = "Canonry" }
      "biopticon-probe-mobile" = { policy = "granted", internal = true, name = "Biopticon Probe" }
    }
  }
}

resource "aws_ssm_parameter" "app_registry" {
  name  = "/${local.prefix}/app-registry"
  type  = "String"
  value = jsonencode(local.app_registry)
}
