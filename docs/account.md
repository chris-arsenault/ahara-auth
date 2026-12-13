# Account app

`account.ahara.io` is a static single-page app (`frontend/`) served by the
`account_site` module in `infrastructure/terraform/website.tf`. It uses the
Account app client (`infrastructure/terraform/account.tf`) on the shared
Cognito pool and calls `api.account.ahara.io` for apps, MFA status, keys and
the operator grants admin.

## Sign-in

The app signs in through managed login at `auth.services.ahara.io` with the
authorization code flow and PKCE (`frontend/src/session.ts`). Tokens live in
`localStorage`, so the session survives closing the tab, and are refreshed
shortly before expiry. The redirect back lands on `/callback`, which redeems the
code.

## Authenticator app

Security → Authenticator app enrolls TOTP by calling the Cognito user API
directly with the access token, which carries the
`aws.cognito.signin.user.admin` scope (`frontend/src/cognitoMfa.ts`). The pool
trigger refuses tokens to an account with internal app access until it has
enrolled.

## Passkeys

Security → Passkeys saves a passkey in 1Password or another passkey manager
through Cognito's managed registration page. Adding a passkey takes two
redirects:

1. A normal sign-in through `/oauth2/authorize`. With a live managed-login
   session this passes straight through; otherwise the person signs in again.
   Registration needs that session.
2. `/passkeys/add` with only `client_id` and `redirect_uri`. Sending the full
   authorize parameters (`state`, PKCE, `scope`) there gets Cognito's
   "Invalid request" page.

The return from `/passkeys/add` reaches `/callback` without an authorization
code. The app checks for the new passkey with `ListWebAuthnCredentials` and,
when the account already uses an authenticator app, enables passkey MFA beside
it so both remain available.

The pool's WebAuthn settings (relying party `auth.services.ahara.io`, required
user verification, passkeys accepted as multi-factor) and its
`PASSWORD`/`WEB_AUTHN` first factors belong to `ahara-infra`. The Account
client enables `ALLOW_USER_AUTH` for this flow.
