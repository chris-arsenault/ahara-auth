//! Cognito pre-authentication and pre-token-generation trigger for the shared
//! pool. Refusing the event refuses the sign-in or token. See
//! docs/recovery.md before changing behavior.

mod store;

use access::{Denial, Grants, BREAK_GLASS_USERNAME};
use lambda_runtime::{service_fn, Error, LambdaEvent};
use serde::Deserialize;
use std::env;
use tracing::info;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CognitoEvent {
    caller_context: CallerContext,
    user_name: String,
    #[serde(default)]
    user_pool_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CallerContext {
    client_id: String,
}

/// Which access rule the trigger applies. `legacy` is the rule ported from
/// ahara-infra; `policies` adds app policies and per-account MFA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Legacy,
    Policies,
}

impl Mode {
    fn from_env() -> Result<Self, Error> {
        match env::var("ACCESS_MODE").as_deref() {
            Err(_) | Ok("legacy") => Ok(Mode::Legacy),
            Ok("policies") => Ok(Mode::Policies),
            Ok(other) => Err(format!("Unsupported ACCESS_MODE: {other}").into()),
        }
    }
}

async fn handler(event: LambdaEvent<serde_json::Value>) -> Result<serde_json::Value, Error> {
    let (payload, _ctx) = event.into_parts();

    let cognito: CognitoEvent = serde_json::from_value(payload.clone())?;
    let client_id = &cognito.caller_context.client_id;
    let username = &cognito.user_name;

    info!(username, client_id, "Application entitlement check");

    if username == BREAK_GLASS_USERNAME {
        info!(username, "Seeded admin access granted");
        return Ok(payload);
    }

    match Mode::from_env()? {
        Mode::Legacy => check_legacy(&cognito).await?,
        Mode::Policies => check_policies(&cognito).await?,
    }
    Ok(payload)
}

async fn check_legacy(event: &CognitoEvent) -> Result<(), Error> {
    let clients = store::clients().await;
    let client_map = store::client_map(clients).await?;
    let grants = store::grants(clients, &event.user_name)
        .await?
        .ok_or(Denial::NoGrant)?;
    let app_key = access::legacy(&event.caller_context.client_id, &client_map, Some(&grants))?;
    info!(username = event.user_name, app = app_key, "Access granted");
    Ok(())
}

async fn check_policies(event: &CognitoEvent) -> Result<(), Error> {
    let clients = store::clients().await;
    let client_map = store::client_map(clients).await?;
    let grants = store::grants(clients, &event.user_name)
        .await?
        .unwrap_or_else(Grants::new);
    let registry = store::registry(clients).await?;
    let admitted = access::admit(
        &event.caller_context.client_id,
        &client_map,
        &registry,
        &grants,
    )?;
    if admitted.needs_mfa
        && !store::mfa_enrolled(clients, &event.user_pool_id, &event.user_name).await?
    {
        info!(
            username = event.user_name,
            app = admitted.app_key,
            "MFA required"
        );
        return Err(Denial::MfaRequired.into());
    }
    info!(
        username = event.user_name,
        app = admitted.app_key,
        needs_mfa = admitted.needs_mfa,
        "Access granted"
    );
    Ok(())
}

/// Runs the Lambda event loop.
pub async fn run() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env().add_directive("info".parse()?),
        )
        .without_time()
        .init();

    lambda_runtime::run(service_fn(handler)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_event_parses_the_principal_and_client() {
        let payload = serde_json::json!({
            "triggerSource":"TokenGeneration_RefreshTokens",
            "callerContext":{"clientId":"external-client-id"},
            "userName":"user", "userPoolId":"us-east-1_x",
            "request":{"userAttributes":{}}, "response":{}
        });
        let event: CognitoEvent = serde_json::from_value(payload).unwrap();
        assert_eq!(event.user_name, "user");
        assert_eq!(event.caller_context.client_id, "external-client-id");
        assert_eq!(event.user_pool_id, "us-east-1_x");
    }

    #[test]
    fn mode_defaults_to_legacy_and_rejects_unknown_values() {
        // Single test: the cases share one process environment.
        env::remove_var("ACCESS_MODE");
        assert_eq!(Mode::from_env().unwrap(), Mode::Legacy);
        env::set_var("ACCESS_MODE", "policies");
        assert_eq!(Mode::from_env().unwrap(), Mode::Policies);
        env::set_var("ACCESS_MODE", "open");
        assert!(Mode::from_env().is_err());
        env::remove_var("ACCESS_MODE");
    }

    #[tokio::test]
    async fn owner_event_is_returned_unchanged_without_lookups() {
        let payload = serde_json::json!({
            "triggerSource":"PreAuthentication_Authentication",
            "callerContext":{"clientId":"unknown-client"},
            "userName":"chris", "request":{"userAttributes":{}}, "response":{}
        });
        let event = LambdaEvent::new(payload.clone(), lambda_runtime::Context::default());
        assert_eq!(handler(event).await.unwrap(), payload);
    }
}
