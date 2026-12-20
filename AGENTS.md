# Repository Instructions

`ahara-auth` owns Ahara identity behavior: the Cognito triggers, app access
policies and grants, per-account MFA enforcement, API keys, the key token
endpoint, the edge key swapper, and the account app. The shared Cognito pool,
its domain and the ALB stay in `ahara-infra`.

- Sulion sign-in must keep working through every change. Deploy pool and
  trigger changes through CI.
- The ALB `jwt-validation` rules are the only token checkers. Products never
  verify tokens, and the edge swapper only converts keys to short-lived JWTs.
- Keep the `/ahara/cognito/owner-subject` break-glass short-circuit in the
  trigger so the platform owner can always sign in.
- Follow `../ahara/INTEGRATION.md` and `../ahara/CI-WORKFLOW.md` for platform
  wiring, Terraform and CI.
- Run `make ci` before committing.
- Do not start local development servers unless explicitly requested.
