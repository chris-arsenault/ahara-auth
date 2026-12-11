# Pool change recovery

Sulion is signed into through the shared pool, and no route to Sulion that
avoids Cognito is confirmed. A broken pool change can therefore lock the owner
out of the environment used to fix it. This page covers how to prevent that,
and how to revert from any machine with a browser.

## What Sulion sign-in depends on

| Link | Where it is defined | Breaks sign-in when |
| --- | --- | --- |
| SRP sign-in against client `sulion-app` with `SOFTWARE_TOKEN_MFA` | `sulion/frontend/src/auth/cognito.ts`, `sulion/infrastructure/terraform/platform.tf` | The client is deleted or its auth flows change |
| Pool `pre_authentication` and `pre_token_generation` triggers | `ahara-infra/infrastructure/terraform/services/identity.tf` (`pre_auth_lambda_arn`) and `services/modules/cognito/main.tf` | The function is missing, Cognito may not invoke it, it errors, or it takes over 5 seconds |
| Trigger short-circuit for username `chris` | the trigger's handler, before any SSM or DynamoDB read | The short-circuit is removed or the event no longer parses |
| Pool MFA mode | `services/modules/cognito/main.tf` (`mfa_configuration`) | An enrolled owner stops being challenged in a way the Sulion UI cannot handle |
| ALB rule `browser_auth`, priority 177 | `sulion/infrastructure/terraform/api.tf` | Its issuer, `client_id` or `token_use` check no longer matches the token |

Because of the short-circuit, the owner's sign-in needs only one thing from the
trigger: an invocable function that returns the event unchanged.

## Pre-flip checks

Any commit that changes the pool's triggers or MFA mode, or the deployed
trigger's behavior, needs all of the following first:

1. The target function is `Active`, and its last update is `Successful`.
2. Its resource policy lets `cognito-idp.amazonaws.com` invoke it, with
   `AWS:SourceArn` set to the pool ARN.
3. The CI `smoke` job (`scripts/smoke-pool-trigger.sh`) has passed against the
   deployed function. It invokes the function for
   `PreAuthentication_Authentication` and every `TokenGeneration_*` source, and
   requires:
   - The owner's events return the payload unchanged.
   - A user with no grant is refused, and so is an unknown client.
   - Every result matches the ahara-infra trigger, while that trigger exists.
   - Cognito may invoke the function from the shared pool.
   The grant path for other users is covered by the unit tests. Matching the
   reference trigger covers it in production.
4. The change is a single commit that `git revert` undoes completely.
5. The owner is available to sign in to Sulion right after the apply.

## Flip and confirm

1. Push the single commit. Wait for the CI apply to finish.
2. The owner signs in to Sulion in a fresh private window, completing TOTP.
3. Check the new function's CloudWatch log group for the owner's
   `Seeded admin access granted` line.
4. Sign in to one other internal app, such as ahara-business.

## Revert

Use the first route that is available.

1. **GitHub web and CI.** On github.com, revert the commit in the repository
   that made the change, either `ahara-infra` or `ahara-auth`. The revert's push
   to `main` re-applies. This needs only a GitHub sign-in.
2. **AWS console.** Open Cognito, then the user pool, then Extensions, then
   Lambda triggers. Set Pre authentication and Pre token generation back to the
   previous function, or set Sign-in, then Multi-factor authentication, back to
   Required. Afterwards, revert the commit too, so the next Terraform apply does
   not undo the fix.
   - Do not use `aws cognito-idp update-user-pool` with partial arguments. It
     resets every omitted setting to its default, including the triggers.

The trigger function in `ahara-infra` (`ahara-auth-trigger`) stays deployed
until the ahara-auth trigger has run in production without incident. Until
then, pointing the pool back at it is always a valid revert.
