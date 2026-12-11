# Repository Instructions

`ahara-auth` owns Ahara identity behavior: the Cognito triggers, app access
policies and grants, per-account MFA enforcement, API keys, the key token
endpoint, the edge key swapper, and the account app. The shared Cognito pool,
its domain and the ALB stay in `ahara-infra`.

- Sulion sign-in must keep working through every change. A change that touches
  the production pool or its trigger follows [docs/recovery.md](docs/recovery.md):
  pre-flip checks first, one revertible commit, applied while the owner can
  confirm sign-in.
- The ALB `jwt-validation` rules are the only token checkers. Products never
  verify tokens, and the edge swapper only converts keys to short-lived JWTs.
- Keep the `chris` break-glass short-circuit in the trigger until the plan
  retires it.
- Follow `../ahara/INTEGRATION.md` and `../ahara/CI-WORKFLOW.md` for platform
  wiring, Terraform and CI.
- Run `make ci` before committing.
- Do not start local development servers unless explicitly requested.
