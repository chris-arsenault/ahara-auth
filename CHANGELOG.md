# Changelog

## Unreleased

- Scaffold the repository, CI and Terraform root.
- Port the pool trigger from `ahara-infra` unchanged, as `ahara-auth-pool-trigger`,
  with a CI smoke job against the deployed function.
- Add app access policies (`open`, `self-serve`, `granted`, `hidden`) and
  per-account MFA to the pool trigger behind `ACCESS_MODE=policies`, the
  deployed mode.
- Add the account API: apps, MFA status, API keys and the operator grants admin
  ported from `ahara-business`.
- Add the key token endpoint, which issues 15-minute KMS-signed JWTs for
  `ahara_` API keys, and its JWKS.
- Add the Lambda@Edge key swapper and the `probe.account.ahara.io` test product.
- Add the RFC 9728 `WWW-Authenticate` challenge to 401s behind the edge.
- Add chat-agent sign-in: a shared CIMD client and policy, one resource server
  per product, and the `ahara_apps` access-token claim, set by the pool trigger
  in `policies` mode on V2 token events. CIMD clients are admitted on
  account-level checks; the product is checked at the ALB from `aud` and
  `ahara_apps`.
- Register Linkdrop (`linkdrop-app`) with its REST API as resource, so API keys
  can include it.
- Let a registry app list `key_resources`, further hosts its API keys may be
  bound to; Arconis keys reach MCP through `mcp.arconis.ahara.io`.
- Offer every registry app when the operator grants access (`GET /admin/apps`),
  not only the apps the operator holds.
- Add passkey enrollment to the account app's Security view: Cognito's
  managed registration saves a passkey in 1Password or another manager, and
  the account keeps its authenticator app.
- Remove the `probe.account.ahara.io` test product; real products now take API
  keys.
