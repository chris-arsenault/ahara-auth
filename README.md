# Ahara Auth

Identity behavior for every Ahara app, internal and public, on the shared
Cognito pool.

## Contents

- [docs/recovery.md](docs/recovery.md): reverting a pool change and the checks
  that must pass before one.
- [docs/adr/](docs/adr/README.md): architecture decisions.
- `backend/access/`: app access decisions (policies, grants, per-account MFA),
  shared by the trigger and the token endpoint.
- `backend/pool-trigger/`: the Cognito pre-authentication and
  pre-token-generation trigger, function `ahara-auth-pool-trigger`.
  `ACCESS_MODE` selects `legacy` (the rule ported from `ahara-infra`) or
  `policies`.
- `backend/keys/`: API key format and hashing, and the JWTs keys are exchanged
  for.
- `backend/account-api/`: `api.account.ahara.io`. It serves the account's apps,
  MFA status and keys, the operator grants admin, `POST /token` and
  `/.well-known/jwks.json`.
- `edge/`: the Lambda@Edge key swapper that product CloudFront distributions
  run on viewer requests.
- `infrastructure/terraform/apps.tf`: the app registry, with each app's access
  policy, internal flag and resource URL.
- `infrastructure/terraform/agents.tf`: chat-agent sign-in. The shared CIMD
  client and policy (allowed agent metadata URLs) and a resource server for
  every registry app with a `resource`, which binds that URL into the token's
  `aud`.
- `infrastructure/terraform/probe.tf`: `probe.account.ahara.io`, a test product
  wired only through the shared `alb-api` key rules and `edge` module.
- `scripts/smoke-pool-trigger.sh`: the pre-flip checks, run by the CI `smoke` job.
- `infrastructure/terraform/`: this repository's AWS resources, state
  `projects/ahara-auth.tfstate`.

## Contracts

| SSM parameter | Meaning |
| --- | --- |
| `/ahara-auth/pool-trigger/arn` | Trigger the shared pool points at |
| `/ahara-auth/app-registry` | App registry JSON read by the trigger and account API |
| `/ahara-auth/key-issuer`, `/ahara-auth/key-jwks` | Issuer and JWKS for `alb-api` `key_auth` |
| `/ahara-auth/edge-swapper/qualified-arn` | Swapper version the `edge` module associates |
| `/ahara/auth-trigger/clients/<app>` | Client ID to app key, published by every app (unchanged contract) |

## Ownership

| Owned here | Owned elsewhere |
| --- | --- |
| Cognito triggers, app policies and grants, per-account MFA enforcement | Cognito pool and `auth.services.ahara.io` domain: `ahara-infra` |
| API keys, key token endpoint, edge key swapper | Shared ALB and its listener: `ahara-infra` |
| Account app at `account.ahara.io` | Per-product clients and ALB rules: product repositories |

## Checks

```bash
make ci
```

CI and deployment run through the shared Ahara workflow on `main`.
