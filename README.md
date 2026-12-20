# Ahara Auth

Identity behavior for every Ahara app, internal and public, on the shared
Cognito pool.

## Contents

- [docs/](docs/README.md): topic references, including the
  [account app](docs/account.md), and [architecture decisions](docs/adr/README.md).
- `backend/access/`: app access decisions (policies, grants, per-account MFA),
  shared by the trigger and the token endpoint.
- `backend/pool-trigger/`: the Cognito pre-signup, pre-authentication and
  pre-token-generation trigger, function `ahara-auth-pool-trigger`. Enforces
  app policies and per-account MFA, injects `ahara_apps` and `ahara_roles`, and
  auto-links verified-email federated sign-ins.
- `backend/keys/`: API key format and hashing, and the JWTs keys are exchanged
  for.
- `backend/account-api/`: `api.account.ahara.io`. It serves the account's apps,
  MFA status and keys, the operator grants admin, `POST /token` and
  `/.well-known/jwks.json`. Operators list every registry app at
  `/admin/apps` to grant it.
- `frontend/`: the account app at `account.ahara.io` for apps, API keys,
  email verification, authenticator and passkey enrollment, and operator grants.
- `edge/`: the Lambda@Edge key swapper that product CloudFront distributions
  run on viewer requests.
- `infrastructure/terraform/apps.tf`: the app registry, with each app's access
  policy, internal flag, resource URL and any further `key_resources`, hosts the
  edge fronts for API keys apart from the resource.
- `infrastructure/terraform/agents.tf`: chat-agent sign-in. The shared CIMD
  client and policy (allowed agent metadata URLs) and a resource server for
  every registry app with a `resource`, which binds that URL into the token's
  `aud`.
- `scripts/smoke-pool-trigger.sh`: deployed trigger checks run by the CI `smoke` job.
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
