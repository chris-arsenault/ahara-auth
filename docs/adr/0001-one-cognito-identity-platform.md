# 0001 - One Cognito identity platform for every Ahara app

- Status: Accepted
- Date: 2026-12-12

## Context

Ahara ran two identity systems. Internal apps signed in through the shared
Cognito pool. Public products (Arconis, Rolling Local) and their MCP
connectors signed in through an Auth0 tenant, whose Free plan limited
connector registration and custom-domain email. A person with both kinds
of app had two accounts, and each system had its own access rules.

The platform needs: web sign-in for every app; claude.ai, ChatGPT and
Antigravity connecting to MCP servers with only a URL; public sign-up for
open products; API keys that coding agents exchange for tokens with no human
step; one account per person; per-app access and per-account MFA; nothing
always-on, at about zero cost, in Terraform.

## Decision

Every app signs in through the shared Cognito pool, and Auth0 is retired.

- **Chat agents** sign in by client ID metadata document (CIMD) through one
  shared app client whose policy lists the allowed agent metadata URLs
  (`infrastructure/terraform/agents.tf`). Each MCP endpoint has its full URL
  registered as a Cognito resource server so RFC 8707 `resource` binding sets
  `aud`. Because Cognito's own OIDC discovery omits `"none"` from
  `token_endpoint_auth_methods_supported` and rejects ChatGPT's
  `private_key_jwt` CIMD document despite its `"none"` support,
  `api.account.ahara.io` serves the shared RFC 8414 discovery document
  (published as `/ahara-auth/agent-issuer`) and thin `/oauth/authorize`,
  `/oauth/token`, and `/oauth/revoke` pass-throughs that normalize only
  ChatGPT's `client_id` to a public-client (`"none"`) mirror under
  `/oauth/clients/chatgpt/*` while Cognito still owns sign-in, MFA and tokens.
- **Access** is decided by the pool trigger from the app registry
  (`apps.tf`: policy `granted`, `open` or `self-serve`) and grants, and adds
  the `ahara_apps` claim. MFA is required for any account with access to an
  internal app.
- **Tokens** are checked only by ALB `jwt-validation` rules on each product's
  routes (issuer, `aud`, `ahara_apps`, `token_use`). Products read claims and
  never verify tokens.
- **API keys** are created in the account app and exchanged for short-lived
  JWTs, by the token endpoint or by the edge key swapper in front of a
  product's API; the same ALB rules check those JWTs.

## Alternatives considered

- **Keep Auth0 for public products** - Two account systems and access models,
  and connector registration limited by the Free plan.
- **A paid Auth0 plan for everything** - A recurring cost for what Cognito
  provides inside the existing platform.
- **Dynamic client registration on Cognito** - Not supported; CIMD covers the
  chat agents without registering a client per agent.
- **Token checks in each product** - Duplicates security-sensitive code and
  drifts; one ALB rule per route keeps the check uniform.

## Consequences

- One account works across all apps. Auth0 accounts did not carry over;
  former Auth0 users sign up again in the pool.
- Adding an MCP server or open product is a registry entry plus the product's
  ALB rules; nothing is registered per agent or per person.
- A new product client signs in only after `ahara-infra`'s next apply, which
  adds it to the trigger's client map and gives it managed login branding.
- The pool's hosted pages live at `auth.services.ahara.io`; `auth.ahara.io`,
  Auth0's former sign-in domain, no longer resolves.
