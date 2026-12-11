# Ahara Auth

Identity behavior for every Ahara app, internal and public, on the shared
Cognito pool.

## Contents

- [docs/recovery.md](docs/recovery.md): reverting a pool change and the checks
  that must pass before one.
- `backend/pool-trigger/`: the Cognito pre-authentication and
  pre-token-generation trigger, function `ahara-auth-pool-trigger`.
- `scripts/smoke-pool-trigger.sh`: the pre-flip checks, run by the CI `smoke` job.
- `infrastructure/terraform/`: this repository's AWS resources, state
  `projects/ahara-auth.tfstate`.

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
