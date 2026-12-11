# Changelog

## Unreleased

- Scaffold the repository, CI and Terraform root.
- Document pool-change recovery and pre-flip checks.
- Port the pool trigger from `ahara-infra` unchanged, as `ahara-auth-pool-trigger`,
  with a CI smoke job comparing it to the original.
- Add app access policies (`open`, `self-serve`, `granted`, `hidden`) and
  per-account MFA to the pool trigger behind `ACCESS_MODE=policies`; the
  deployed mode stays `legacy`.
- Add the account API: apps, MFA status, API keys and the operator grants admin
  ported from `ahara-business`.
- Add the key token endpoint, which issues 15-minute KMS-signed JWTs for
  `ahara_` API keys, and its JWKS.
- Add the Lambda@Edge key swapper and the `probe.account.ahara.io` test product.
